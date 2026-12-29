//! Allowlisted, non-privileged installer for provider CLIs and host prerequisites.
//!
//! The front end only ever passes dependency *ids*; every command line is built
//! here from a fixed catalog, so no arbitrary command string can cross the IPC
//! boundary. Installers run without elevation, with an explicit environment
//! allowlist and a bounded timeout.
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
use std::time::Duration;
#[cfg(any(test, windows))]
use std::time::Instant;

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Wall-clock limit for one dependency install.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
/// Wall-clock limit for one read-only detection/auth probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum characters of installer output returned to the UI.
const MAX_OUTPUT_CHARS: usize = 2000;
/// Bytes of each output stream retained in memory (the tail is kept).
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
/// How long to wait for output readers once the child is gone.
const READER_GRACE: Duration = Duration::from_secs(2);
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Inherited environment needed for platform and package-manager operation.
/// PATH is set separately to the same augmented search path used for detection.
const INSTALL_ENV_VARS: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "HOMEBREW_NO_AUTO_UPDATE",
    "HOMEBREW_PREFIX",
    "HOMEBREW_CELLAR",
    "HOMEBREW_REPOSITORY",
    "UV_CACHE_DIR",
    "UV_TOOL_DIR",
    "UV_TOOL_BIN_DIR",
];

#[cfg(windows)]
const WINDOWS_INSTALL_ENV_VARS: &[&str] = &[
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "PUBLIC",
    "SYSTEMDRIVE",
];

#[cfg(windows)]
const WINDOWS_PROBE_ENV_VARS: &[&str] = &["SYSTEMROOT", "WINDIR"];

/// Minimal config environment forwarded to read-only detection/auth probes.
const PROBE_ENV_VARS: &[&str] = &[
    "HOME",
    "USER",
    "XDG_CONFIG_HOME",
    "GH_CONFIG_DIR",
    "GLAB_CONFIG_DIR",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DependencyCategory {
    ProviderCli,
    HostPrerequisite,
    OptionalIntegration,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_detail: Option<String>,
    #[serde(default)]
    pub requires_replace_confirmation: bool,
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
    /// Git via Homebrew (macOS); manual on Windows and Linux.
    Git,
    /// Bundled `mars` CLI linked onto user PATH via `cli_install`; manual fallback in dev builds.
    BundledMars,
    /// Node.js and npm via Homebrew (macOS); manual on Windows and Linux.
    Node,
    /// Lima via Homebrew (macOS only).
    Lima,
    /// GitHub CLI (`gh`) via Homebrew (macOS); manual on Windows and Linux.
    GitHubCli,
    /// GitLab CLI (`glab`) via Homebrew (macOS); manual on Windows and Linux.
    GitLabCli,
    /// Never installed automatically.
    Manual(&'static str),
    /// `npm install -g <package>`.
    NpmGlobal(&'static str),
    /// `uv tool install mistral-vibe`.
    Vibe,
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

/// Dependency order matters: `git` is first (required for all local MARS
/// worktrees/diffs/integration), and `node` precedes every npm-based recipe.
const CATALOG: &[Spec] = &[
    Spec {
        id: "git",
        display_name: "Git",
        category: DependencyCategory::HostPrerequisite,
        binaries: &["git"],
        macos_only: false,
        kind: InstallKind::Git,
    },
    Spec {
        id: "mars",
        display_name: "MARS CLI",
        category: DependencyCategory::HostPrerequisite,
        binaries: &["mars"],
        macos_only: false,
        kind: InstallKind::BundledMars,
    },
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
        id: "antigravity-cli",
        display_name: "Antigravity CLI (agy)",
        category: DependencyCategory::ProviderCli,
        binaries: &["agy"],
        macos_only: false,
        kind: InstallKind::Manual(
            "Follow Google's Antigravity CLI setup instructions for your OS at https://antigravity.google/docs/getting-started/?app=antigravity&tab=cli and verify with agy --version.",
        ),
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
        kind: InstallKind::Manual(
            "Follow the Grok Build terminal installation instructions for your OS at https://docs.grok.com/build/overview#install and verify with grok --version.",
        ),
    },
    Spec {
        id: "cursor",
        display_name: "Cursor",
        category: DependencyCategory::ProviderCli,
        binaries: &["cursor-agent", "cursor"],
        macos_only: false,
        kind: InstallKind::Manual(
            "Follow the official Cursor Agent CLI setup at https://prod.cursor.com/blog/cli#get-started-with-the-cli, or install the Cursor desktop app from https://cursor.com/download and add the cursor command to PATH.",
        ),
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
    Spec {
        id: "github-cli",
        display_name: "GitHub CLI (gh)",
        category: DependencyCategory::OptionalIntegration,
        binaries: &["gh"],
        macos_only: false,
        kind: InstallKind::GitHubCli,
    },
    Spec {
        id: "gitlab-cli",
        display_name: "GitLab CLI (glab)",
        category: DependencyCategory::OptionalIntegration,
        binaries: &["glab"],
        macos_only: false,
        kind: InstallKind::GitLabCli,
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

/// Resolve every matching executable on `path`, honoring `PATHEXT` on Windows.
fn find_binaries(binary: &str, path: &OsStr) -> Vec<PathBuf> {
    if binary.is_empty() {
        return Vec::new();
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
    let mut found = Vec::new();
    for dir in std::env::split_paths(path) {
        for ext in &extensions {
            let candidate = dir.join(format!("{binary}{ext}"));
            if is_executable(&candidate) && !found.contains(&candidate) {
                found.push(candidate);
            }
        }
        let direct = dir.join(binary);
        if is_executable(&direct) && !found.contains(&direct) {
            found.push(direct);
        }
    }
    found
}

/// Resolve an executable on `path`, honoring `PATHEXT` on Windows.
fn find_binary(binary: &str, path: &OsStr) -> Option<PathBuf> {
    find_binaries(binary, path).into_iter().next()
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForgeAuthState {
    Connected,
    NotSignedIn,
}

trait HostProbe {
    fn is_working_git(&self, candidate: &Path, os: Os, path: &OsStr) -> bool;
    fn mars_cli_status(&self) -> crate::cli_install::CliInstallStatus;
    fn forge_auth_status(&self, id: &str, binary: &Path, path: &OsStr) -> ForgeAuthState;
}

struct LiveHostProbe;

impl HostProbe for LiveHostProbe {
    fn is_working_git(&self, candidate: &Path, os: Os, path: &OsStr) -> bool {
        if os != Os::Mac {
            return true;
        }
        probe_macos_git(candidate, path)
    }

    fn mars_cli_status(&self) -> crate::cli_install::CliInstallStatus {
        crate::cli_install::inspect_cli_install_status()
    }

    fn forge_auth_status(&self, id: &str, binary: &Path, path: &OsStr) -> ForgeAuthState {
        match id {
            "github-cli" | "gitlab-cli" => {
                if run_probe_exit_code(binary, &["auth", "status"], path, PROBE_TIMEOUT) == Some(0)
                {
                    ForgeAuthState::Connected
                } else {
                    ForgeAuthState::NotSignedIn
                }
            }
            _ => ForgeAuthState::NotSignedIn,
        }
    }
}

/// On macOS, `/usr/bin/git` is an `xcrun` stub that prompts for Xcode Command
/// Line Tools when none are installed. Check `/usr/bin/xcode-select -p` first
/// (non-interactive, never opens a GUI prompt) before running `git --version`.
fn probe_macos_git(candidate: &Path, path: &OsStr) -> bool {
    if candidate == Path::new("/usr/bin/git")
        && run_probe_exit_code(
            Path::new("/usr/bin/xcode-select"),
            &["-p"],
            path,
            PROBE_TIMEOUT,
        ) != Some(0)
    {
        return false;
    }
    run_probe_exit_code(candidate, &["--version"], path, PROBE_TIMEOUT) == Some(0)
}

fn resolve_mars_installed(
    path: &OsStr,
    cli_status: &crate::cli_install::CliInstallStatus,
) -> Option<PathBuf> {
    if let Some(found) = find_binary("mars", path) {
        return Some(found);
    }
    if cli_status.on_path {
        return cli_status
            .install_target_path
            .as_deref()
            .or(cli_status.bundled_binary_path.as_deref())
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from("mars")));
    }
    None
}

fn resolve_installed_with(
    spec: &Spec,
    os: Os,
    path: &OsStr,
    probe: &dyn HostProbe,
    mars_status: Option<&crate::cli_install::CliInstallStatus>,
) -> Option<PathBuf> {
    match spec.id {
        "git" => find_binaries("git", path)
            .into_iter()
            .find(|candidate| probe.is_working_git(candidate, os, path)),
        "mars" => match mars_status {
            Some(status) => resolve_mars_installed(path, status),
            None => resolve_mars_installed(path, &probe.mars_cli_status()),
        },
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

const NPM_PREREQUISITE_NOTE: &str = "Requires Node.js & npm. Install Node.js 22+ first.";
const MARS_BUNDLE_INSTALL_DISPLAY: &str = "Link bundled mars CLI to user PATH";
const MARS_REPLACE_CONFIRMATION_NOTE: &str =
    "An existing non-bundle mars binary is already at the install path. Confirm replacement to link the bundled CLI.";
const MARS_DEV_MANUAL_NOTE: &str =
    "Install with nix profile install or cargo install --locked --path crates/mars --bin mars.";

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
    BundledMars(String),
    Manual(String),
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
    Plan::Manual(note.to_string())
}

fn plan_for_with(
    spec: &Spec,
    os: Os,
    path: &OsStr,
    mars_status: Option<&crate::cli_install::CliInstallStatus>,
) -> Plan {
    let has = |binary: &str| find_binary(binary, path).is_some();
    match spec.kind {
        InstallKind::Git => match os {
            Os::Mac if has("brew") => Plan::Auto(simple_recipe("brew", &["install", "git"])),
            Os::Mac => manual(
                "Install Homebrew (`brew install git`), Xcode Command Line Tools (`xcode-select --install`), or download Git from https://git-scm.com/downloads.",
            ),
            Os::Windows => manual(
                "Install Git for Windows via `winget install --id Git.Git -e` or download from https://git-scm.com/downloads.",
            ),
            Os::Linux => manual(
                "Install Git via your distribution package manager (for example, `sudo apt install git`) or from https://git-scm.com/downloads.",
            ),
        },
        InstallKind::BundledMars => match mars_status {
            Some(status) if status.bundled_available && !status.existing_non_bundle_binary => {
                Plan::BundledMars(MARS_BUNDLE_INSTALL_DISPLAY.to_string())
            }
            Some(status) if status.bundled_available && status.existing_non_bundle_binary => {
                manual(MARS_REPLACE_CONFIRMATION_NOTE)
            }
            _ => manual(MARS_DEV_MANUAL_NOTE),
        },
        InstallKind::Manual(note) => manual(note),
        InstallKind::Node => match os {
            Os::Mac if has("brew") => Plan::Auto(simple_recipe("brew", &["install", "node"])),
            Os::Mac => manual("Install Homebrew or Node.js 22+ from nodejs.org"),
            // winget's OpenJS.NodeJS.LTS is a machine-wide MSI that raises UAC, so it is never automated.
            Os::Windows => manual(
                "Install Node.js 22+ from nodejs.org or via nvm-windows before running npm-based installs.",
            ),
            Os::Linux => manual("Install Node.js 22+ via your Linux package manager or nvm."),
        },
        InstallKind::Lima => match os {
            Os::Mac if has("brew") => Plan::Auto(simple_recipe("brew", &["install", "lima"])),
            _ => manual("Install Homebrew first, then run brew install lima."),
        },
        InstallKind::GitHubCli => match os {
            Os::Mac if has("brew") => Plan::Auto(simple_recipe("brew", &["install", "gh"])),
            Os::Mac => manual(
                "Install Homebrew (`brew install gh`) or download GitHub CLI from https://cli.github.com.",
            ),
            Os::Windows | Os::Linux => {
                manual("Install GitHub CLI from https://cli.github.com.")
            }
        },
        InstallKind::GitLabCli => match os {
            Os::Mac if has("brew") => Plan::Auto(simple_recipe("brew", &["install", "glab"])),
            Os::Mac => manual(
                "Install Homebrew (`brew install glab`) or download GitLab CLI from https://gitlab.com/gitlab-org/cli.",
            ),
            Os::Windows | Os::Linux => {
                manual("Install GitLab CLI from https://gitlab.com/gitlab-org/cli.")
            }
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
    }
}

fn forge_connection_fields(
    spec: &Spec,
    resolved: Option<&Path>,
    path: &OsStr,
    probe: &dyn HostProbe,
) -> (Option<String>, Option<String>) {
    let Some(binary) = resolved else {
        return (None, None);
    };
    if spec.category != DependencyCategory::OptionalIntegration {
        return (None, None);
    }
    match (spec.id, probe.forge_auth_status(spec.id, binary, path)) {
        ("github-cli", ForgeAuthState::Connected) => (
            Some("connected".to_string()),
            Some("Authenticated with GitHub".to_string()),
        ),
        ("github-cli", ForgeAuthState::NotSignedIn) => (
            Some("not-signed-in".to_string()),
            Some("Run `gh auth login` to connect GitHub for remote backups and PRs.".to_string()),
        ),
        ("gitlab-cli", ForgeAuthState::Connected) => (
            Some("connected".to_string()),
            Some("Authenticated with GitLab".to_string()),
        ),
        ("gitlab-cli", ForgeAuthState::NotSignedIn) => (
            Some("not-signed-in".to_string()),
            Some("Run `glab auth login` to connect GitLab for remote backups and MRs.".to_string()),
        ),
        _ => (None, None),
    }
}

fn status_for_with(spec: &Spec, os: Os, path: &OsStr, probe: &dyn HostProbe) -> DependencyStatus {
    let mars_status =
        matches!(spec.kind, InstallKind::BundledMars).then(|| probe.mars_cli_status());
    let resolved = resolve_installed_with(spec, os, path, probe, mars_status.as_ref());
    let installed = resolved.is_some();
    let (can_auto_install, install_command_display, manual_note) =
        match plan_for_with(spec, os, path, mars_status.as_ref()) {
            Plan::Auto(recipe) if recipe.needs_npm && find_binary("npm", path).is_none() => (
                false,
                Some(recipe.display),
                Some(NPM_PREREQUISITE_NOTE.to_string()),
            ),
            Plan::Auto(recipe) => (true, Some(recipe.display), None),
            Plan::BundledMars(display) => (true, Some(display), None),
            Plan::Manual(note) => (false, None, Some(note)),
        };
    let requires_replace_confirmation = !installed
        && mars_status
            .as_ref()
            .is_some_and(|status| status.bundled_available && status.existing_non_bundle_binary);
    let (connection_status, connection_detail) =
        forge_connection_fields(spec, resolved.as_deref(), path, probe);
    DependencyStatus {
        id: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        category: spec.category,
        installed,
        can_auto_install,
        install_command_display,
        manual_note,
        resolved_path: resolved.map(|found| found.to_string_lossy().into_owned()),
        connection_status,
        connection_detail,
        requires_replace_confirmation,
    }
}

fn statuses_with(os: Os, path: &OsStr, probe: &dyn HostProbe) -> Vec<DependencyStatus> {
    catalog(os)
        .map(|spec| status_for_with(spec, os, path, probe))
        .collect()
}

/// Live detection of every dependency in catalog (dependency) order.
pub fn list_dependencies() -> Vec<DependencyStatus> {
    statuses_with(Os::current(), &augmented_path(), &LiveHostProbe)
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

fn is_unauthenticated_proxy(value: &OsStr) -> bool {
    let Some(value) = value.to_str() else {
        return false;
    };
    let Some((scheme, endpoint)) = value.split_once("://") else {
        return false;
    };
    if !["http", "https", "socks5", "socks5h"]
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    {
        return false;
    }
    // Accept only a host and optional port, with an optional trailing slash.
    // This excludes raw and percent-encoded userinfo and ambiguous separators.
    let authority = endpoint.strip_suffix('/').unwrap_or(endpoint);
    let port = if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((address, suffix)) = ipv6.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        suffix
    } else {
        let (host, _) = authority.split_once(':').unwrap_or((authority, ""));
        if host.is_empty()
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            return false;
        }
        &authority[host.len()..]
    };
    port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| {
            digits.bytes().all(|byte| byte.is_ascii_digit()) && digits.parse::<u16>().is_ok()
        })
}

fn should_forward_install_env(name: &str, value: &OsStr) -> bool {
    !matches!(
        name,
        "HTTP_PROXY" | "HTTPS_PROXY" | "http_proxy" | "https_proxy"
    ) || is_unauthenticated_proxy(value)
}

fn build_command(program: &Path, args: &[String], path: &OsStr) -> Command {
    let mut command = Command::new(program);
    let allowed = INSTALL_ENV_VARS.iter();
    #[cfg(windows)]
    let allowed = allowed.chain(WINDOWS_INSTALL_ENV_VARS);
    command
        .args(args)
        .env_clear()
        .envs(allowed.filter_map(|&name| {
            let value = std::env::var_os(name)?;
            should_forward_install_env(name, &value).then_some((name, value))
        }))
        .env("PATH", path)
        .env("CI", "true")
        .env("NONINTERACTIVE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn build_probe_command(program: &Path, args: &[String], path: &OsStr) -> Command {
    let mut command = Command::new(program);
    let allowed = PROBE_ENV_VARS.iter();
    #[cfg(windows)]
    let allowed = allowed.chain(WINDOWS_PROBE_ENV_VARS);
    command
        .args(args)
        .env_clear()
        .envs(allowed.filter_map(|&name| std::env::var_os(name).map(|value| (name, value))))
        .env("PATH", path)
        .env("GH_PROMPT_DISABLED", "1")
        .env("NO_COLOR", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("NONINTERACTIVE", "1")
        .env("CI", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[cfg(unix)]
const INSTALL_SUPERVISOR: &str = r#"
watch_parent() {
    # Keep the guard alive through SIGTERM so it can enforce SIGKILL.
    trap '' TERM
    if ! IFS= read -r unused; then
        kill -s TERM -- "-$$"
        PATH=/usr/bin:/bin:/run/current-system/sw/bin command sleep 1
        kill -s KILL -- "-$$"
    fi
}

exec 4<&0 </dev/null
# The leader must survive a group TERM during the handoff from the watcher.
# A caught signal is reset when the installer execs.
trap ':' TERM
watch_parent <&4 4<&- 3>&- >/dev/null 2>&1 &
watcher=$!
"$@" 4<&- 3>&- &
wait "$!"
status=$?

# Reap the watcher and take over its read before Rust tears down the group.
# Publishing the status separately keeps parent-death protection armed even
# after the installer itself has exited.
kill -s KILL "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
# A dead Rust parent may have closed the status reader during the handoff.
trap '' PIPE
printf '%s\n' "$status" >&3 2>/dev/null
exec 3>&-
watch_parent <&4 4<&- >/dev/null 2>&1
"#;

#[cfg(unix)]
struct UnixContainment {
    parent_writer: std::io::PipeWriter,
    status_reader: std::io::PipeReader,
}

#[cfg(unix)]
fn supervised_command_with(
    mut command: Command,
    program: &Path,
    args: &[String],
) -> std::io::Result<(Command, UnixContainment)> {
    // Pass the liveness reader through exec as stdin. The close-on-exec
    // writer stays in Rust, so even SIGKILL signals EOF.
    let (parent_reader, parent_writer) = std::io::pipe()?;
    let (status_reader, status_writer) = std::io::pipe()?;
    command
        .args(["-c", INSTALL_SUPERVISOR, "mars-installer"])
        .arg(program)
        .args(args)
        .stdin(Stdio::from(parent_reader))
        .process_group(0);
    // SAFETY: The closure owns the descriptor and uses only dup2/fcntl and
    // errno access before exec. File descriptor 3 is the shell's status channel.
    unsafe {
        command.pre_exec(move || {
            let fd = status_writer.as_raw_fd();
            let result = if fd == 3 {
                libc::fcntl(fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, 3)
            };
            if result == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok((
        command,
        UnixContainment {
            parent_writer,
            status_reader,
        },
    ))
}

#[cfg(unix)]
fn supervised_command(
    program: &Path,
    args: &[String],
    path: &OsStr,
) -> std::io::Result<(Command, UnixContainment)> {
    supervised_command_with(
        build_command(Path::new("/bin/sh"), &[], path),
        program,
        args,
    )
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

#[cfg(unix)]
fn wait_for_installer(
    child: &mut Child,
    containment: UnixContainment,
    timeout: Duration,
) -> Result<Option<i32>, String> {
    let UnixContainment {
        parent_writer,
        status_reader,
    } = containment;
    let result = match spawn_reader(status_reader).recv_timeout(timeout) {
        Ok(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.trim().parse::<u8>().ok())
            .map(|code| Some(i32::from(code)))
            .ok_or_else(|| "Installer supervisor exited without a valid exit code".to_string()),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(timeout_error(timeout)),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err("Failed to read installer exit code".to_string())
        }
    };

    // Keep the leader unreaped until the whole group has been killed.
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: The child became its own process group leader before exec.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let reaped = child.wait();
    drop(parent_writer);
    result.and_then(|code| {
        reaped
            .map(|_| code)
            .map_err(|error| format!("Failed to reap installer: {error}"))
    })
}

#[cfg(windows)]
fn wait_for_installer(
    child: &mut Child,
    job: std::os::windows::io::OwnedHandle,
    timeout: Duration,
) -> Result<Option<i32>, String> {
    let deadline = Instant::now() + timeout;
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status.code()),
            Ok(None) if Instant::now() >= deadline => break Err(timeout_error(timeout)),
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(format!("Failed to wait for installer: {error}")),
        }
    };
    drop(job);
    if result.is_err() {
        let _ = child.kill();
    }
    let reaped = child.wait();
    result.and_then(|code| {
        reaped
            .map(|_| code)
            .map_err(|error| format!("Failed to reap installer: {error}"))
    })
}

fn timeout_error(timeout: Duration) -> String {
    format!("Installation timed out after {}s", timeout.as_secs())
}

fn run_probe_exit_code(
    program: &Path,
    args: &[&str],
    path: &OsStr,
    timeout: Duration,
) -> Option<i32> {
    let owned_args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    #[cfg(windows)]
    let spawned = windows::spawn(&mut build_probe_command(program, &owned_args, path));
    #[cfg(unix)]
    let spawned = supervised_command_with(
        build_probe_command(Path::new("/bin/sh"), &[], path),
        program,
        &owned_args,
    )
    .and_then(|(mut command, containment)| command.spawn().map(|child| (child, containment)));
    let (mut child, containment) = spawned.ok()?;
    wait_for_installer(&mut child, containment, timeout)
        .ok()
        .flatten()
}

fn run_command(program: &Path, args: &[String], path: &OsStr, timeout: Duration) -> RunOutcome {
    #[cfg(windows)]
    let spawned = windows::spawn(&mut build_command(program, args, path));
    #[cfg(unix)]
    let spawned = supervised_command(program, args, path)
        .and_then(|(mut command, writer)| command.spawn().map(|child| (child, writer)));
    let (mut child, containment) = match spawned {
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
    let mut outcome = RunOutcome::default();
    // Tear down remaining descendants before collecting output. They can
    // outlive even a successful installer and keep the output pipes open.
    match wait_for_installer(&mut child, containment, timeout) {
        Ok(code) => {
            outcome.success = code == Some(0);
            outcome.exit_code = code;
            if !outcome.success {
                outcome.error = Some(match code {
                    Some(code) => format!("Installer exited with code {code}"),
                    None => "Installer was terminated by a signal".to_string(),
                });
            }
        }
        Err(error) => outcome.error = Some(error),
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

fn install_bundled_mars<F>(
    spec: &Spec,
    os: Os,
    path: &OsStr,
    probe: &dyn HostProbe,
    installer: F,
) -> InstallItemResult
where
    F: FnOnce() -> Result<crate::cli_install::CliInstallStatus, String>,
{
    let cli_status = probe.mars_cli_status();
    let plan = plan_for_with(spec, os, path, Some(&cli_status));
    let display = match &plan {
        Plan::Auto(recipe) => recipe.display.clone(),
        Plan::BundledMars(display) => display.clone(),
        Plan::Manual(_) => String::new(),
    };
    if resolve_mars_installed(path, &cli_status).is_some() {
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
    match plan {
        Plan::BundledMars(_) => match installer() {
            Ok(updated) => {
                let installed_after = updated.on_path
                    || updated.installed_via_bundle
                    || find_binary("mars", path).is_some();
                let error = (!installed_after).then(|| {
                    "Bundled mars CLI was installed, but mars could not be found on PATH."
                        .to_string()
                });
                InstallItemResult {
                    id: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    command_display: display,
                    succeeded: installed_after,
                    installed_after,
                    exit_code: Some(0),
                    output_summary: updated.detail,
                    error,
                }
            }
            Err(message) => InstallItemResult {
                id: spec.id.to_string(),
                display_name: spec.display_name.to_string(),
                command_display: display,
                succeeded: false,
                installed_after: false,
                exit_code: Some(1),
                output_summary: String::new(),
                error: Some(message),
            },
        },
        Plan::Manual(note) => failure(spec, display, note),
        Plan::Auto(_) => failure(
            spec,
            display,
            "Unexpected install plan for MARS CLI.".to_string(),
        ),
    }
}

fn install_one(spec: &Spec, os: Os) -> InstallItemResult {
    let path = augmented_path();
    let probe = LiveHostProbe;
    if matches!(spec.kind, InstallKind::BundledMars) {
        return install_bundled_mars(spec, os, &path, &probe, || {
            crate::cli_install::install_bundled_cli(false)
        });
    }
    let plan = plan_for_with(spec, os, &path, None);
    let display = match &plan {
        Plan::Auto(recipe) => recipe.display.clone(),
        Plan::BundledMars(display) => display.clone(),
        Plan::Manual(_) => String::new(),
    };
    if resolve_installed_with(spec, os, &path, &probe, None).is_some() {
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
        Plan::Manual(note) => return failure(spec, display, note),
        Plan::BundledMars(_) => {
            return failure(
                spec,
                display,
                "Unexpected bundled install plan.".to_string(),
            );
        }
    };
    let program = match find_binary(recipe.program, &path) {
        Some(program) => program,
        None if recipe.needs_npm => {
            return failure(spec, display, NPM_PREREQUISITE_NOTE.to_string());
        }
        None => {
            return failure(
                spec,
                display,
                format!("{} was not found on PATH.", recipe.program),
            );
        }
    };
    let outcome = run_command(&program, &recipe.args, &path, INSTALL_TIMEOUT);
    let installed_after =
        resolve_installed_with(spec, os, &augmented_path(), &probe, None).is_some();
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

fn select_specs_with(
    os: Os,
    ids: Option<&[String]>,
    path: &OsStr,
    probe: &dyn HostProbe,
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
            let current = statuses_with(os, path, probe);
            Ok(catalog(os)
                .filter(|spec| {
                    spec.category == DependencyCategory::HostPrerequisite
                        && current.iter().any(|status| {
                            status.id == spec.id && !status.installed && status.can_auto_install
                        })
                })
                .collect())
        }
    }
}

/// Install the selected dependencies sequentially, in catalog order.
/// `None` selects every missing, auto-installable required host prerequisite
/// (excluding provider CLIs and optional integrations).
pub fn install_missing_dependencies(
    ids: Option<Vec<String>>,
) -> Result<Vec<InstallItemResult>, String> {
    let os = Os::current();
    let selected = select_specs_with(os, ids.as_deref(), &augmented_path(), &LiveHostProbe)?;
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
    use crate::cli_install::CliInstallStatus;
    use std::collections::BTreeSet;

    fn default_mars_status() -> CliInstallStatus {
        CliInstallStatus {
            platform: "linux".to_string(),
            bundled_binary_path: None,
            bundled_available: false,
            install_target_path: None,
            installed_via_bundle: false,
            existing_non_bundle_binary: false,
            on_path: false,
            needs_shell_path_hint: false,
            shell_path_snippet: None,
            detail: "The bundled `mars` CLI was not found beside this app.".to_string(),
        }
    }

    type GitProbeFn = Box<dyn Fn(&Path) -> bool>;
    type ForgeAuthProbeFn = Box<dyn Fn(&str, &Path) -> ForgeAuthState>;

    struct FakeHostProbe {
        git_working: GitProbeFn,
        mars_status: CliInstallStatus,
        forge_auth: ForgeAuthProbeFn,
    }

    impl Default for FakeHostProbe {
        fn default() -> Self {
            Self {
                git_working: Box::new(|_| true),
                mars_status: default_mars_status(),
                forge_auth: Box::new(|_, _| ForgeAuthState::NotSignedIn),
            }
        }
    }

    impl HostProbe for FakeHostProbe {
        fn is_working_git(&self, candidate: &Path, _os: Os, _path: &OsStr) -> bool {
            (self.git_working)(candidate)
        }

        fn mars_cli_status(&self) -> CliInstallStatus {
            self.mars_status.clone()
        }

        fn forge_auth_status(&self, id: &str, binary: &Path, _path: &OsStr) -> ForgeAuthState {
            (self.forge_auth)(id, binary)
        }
    }

    fn plan_for(spec: &Spec, os: Os, path: &OsStr) -> Plan {
        plan_for_with(spec, os, path, None)
    }

    fn resolve_installed(spec: &Spec, path: &OsStr) -> Option<PathBuf> {
        resolve_installed_with(spec, Os::Linux, path, &FakeHostProbe::default(), None)
    }

    fn status_for(spec: &Spec, os: Os, path: &OsStr) -> DependencyStatus {
        status_for_with(spec, os, path, &FakeHostProbe::default())
    }

    fn statuses(os: Os, path: &OsStr) -> Vec<DependencyStatus> {
        statuses_with(os, path, &FakeHostProbe::default())
    }

    fn select_specs(
        os: Os,
        ids: Option<&[String]>,
        path: &OsStr,
    ) -> Result<Vec<&'static Spec>, String> {
        select_specs_with(os, ids, path, &FakeHostProbe::default())
    }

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
    fn catalog_places_git_first_and_node_before_npm_recipes() {
        let ids: Vec<&str> = catalog(Os::Mac).map(|spec| spec.id).collect();
        assert_eq!(ids.first(), Some(&"git"));
        let node = ids.iter().position(|id| *id == "node").expect("node");
        for spec in catalog(Os::Mac) {
            if matches!(spec.kind, InstallKind::NpmGlobal(_)) {
                let index = ids.iter().position(|id| *id == spec.id).expect("npm spec");
                assert!(node < index, "{} must follow node", spec.id);
            }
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
            Plan::Manual(_)
        ));
    }

    #[cfg(unix)]
    const UNSHARED_ENV_NAMES: &[&str] = &[
        "PRIVATE_KEY",
        "DB_PASSWD",
        "SESSION_COOKIE",
        "GROK_AUTH_PATH",
        "OPENAI_API_KEY",
        "SSH_AUTH_SOCK",
        "MARS_UNKNOWN_TEST_SETTING",
    ];

    #[cfg(unix)]
    fn installer_test_helper(name: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command.args([
            "--exact",
            &format!("installer::tests::{name}"),
            "--ignored",
            "--nocapture",
        ]);
        command
    }

    #[cfg(unix)]
    #[test]
    fn installer_inherits_only_allowlisted_environment() {
        // Seed a separate test process instead of mutating the parallel test harness's environment.
        let result = installer_test_helper("probe_installer_environment")
            .env_clear()
            .envs([
                ("PATH", "/parent/path"),
                ("HOME", "/fixture/home"),
                ("TMPDIR", "/fixture/tmp"),
                ("UV_CACHE_DIR", "/fixture/cache"),
                ("CI", "false"),
                ("HTTP_PROXY", "http://user:pass@proxy.example:8080"),
                ("HTTPS_PROXY", "https://token@proxy.example:8443"),
                ("http_proxy", "http://127.0.0.1:1055"),
                ("https_proxy", "http://user%3Apass%40proxy.example:8080"),
            ])
            .envs(UNSHARED_ENV_NAMES.iter().map(|&name| (name, "fixture")))
            .output()
            .expect("run environment probe");
        let output = String::from_utf8_lossy(&result.stdout);
        assert!(result.status.success(), "{output}");
        assert!(output.contains("1 passed"), "{output}");
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run by installer_inherits_only_allowlisted_environment"]
    fn probe_installer_environment() {
        let mut script = String::new();
        for name in UNSHARED_ENV_NAMES {
            assert_eq!(std::env::var(name).as_deref(), Ok("fixture"));
        }
        for name in
            UNSHARED_ENV_NAMES
                .iter()
                .copied()
                .chain(["HTTP_PROXY", "HTTPS_PROXY", "https_proxy"])
        {
            script.push_str(&format!(
                "if [ \"${{{name}+present}}\" ]; then echo {name}; fi\n"
            ));
        }
        script.push_str(
            r#"printf '%s\n' "$PATH" "$HOME" "$TMPDIR" "$UV_CACHE_DIR" "$CI" "$NONINTERACTIVE" "$GIT_TERMINAL_PROMPT" "$http_proxy""#,
        );
        let outcome = run_command(
            Path::new("/bin/sh"),
            &["-c".to_owned(), script],
            OsStr::new("/usr/bin:/bin"),
            Duration::from_secs(10),
        );
        assert!(outcome.success, "{outcome:?}");
        assert_eq!(
            outcome.output,
            "/usr/bin:/bin\n/fixture/home\n/fixture/tmp\n/fixture/cache\ntrue\n1\n0\nhttp://127.0.0.1:1055"
        );
    }

    #[test]
    fn proxy_environment_requires_an_unauthenticated_endpoint_for_every_alias() {
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            for rejected in [
                "http://user:pass@proxy.example:8080",
                "https://token@proxy.example:8443",
                "http://user%3Apass%40proxy.example:8080",
                "http://user%3Apass@proxy.example:8080",
                "http://user\t@proxy.example:8080",
                "http://proxy.example:8080\n",
                "http://proxy .example:8080",
                "http://proxy.example\\@other.example:8080",
                "http:///proxy.example:8080",
                "ftp://proxy.example:8080",
            ] {
                assert!(!should_forward_install_env(name, OsStr::new(rejected)));
            }
            for accepted in [
                "http://127.0.0.1:1055",
                "socks5h://127.0.0.1:1080",
                "SOCKS5://[::1]:1080",
                "https://proxy.lan/",
            ] {
                assert!(should_forward_install_env(name, OsStr::new(accepted)));
            }
        }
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
        assert_eq!(listed[0].id, "git");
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
        let with_brew = fake_bin_dir(&["brew"]);
        let node = find_spec(Os::Mac, "node").expect("node");
        assert!(matches!(
            plan_for(node, Os::Mac, &path_of(&empty)),
            Plan::Manual(_)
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
            Plan::Manual(_)
        ));

        let codex = find_spec(Os::Mac, "codex-cli").expect("codex");
        let Plan::Auto(recipe) = plan_for(codex, Os::Mac, &path_of(&empty)) else {
            panic!("npm recipe");
        };
        assert_eq!(recipe.display, "npm install -g @openai/codex");
        assert_eq!(recipe.args, ["install", "-g", "@openai/codex"]);
    }

    #[test]
    fn remote_script_providers_are_manual_on_every_platform() {
        let binaries = fake_bin_dir(&["curl", "sh", "bash", "powershell", "npm"]);
        let path = path_of(&binaries);
        for os in [Os::Mac, Os::Windows, Os::Linux] {
            let automatic = select_specs(os, None, &path).expect("automatic selection");
            for (id, official_site) in [
                ("antigravity-cli", "https://antigravity.google/"),
                ("grok-cli", "https://docs.grok.com/"),
                ("cursor", "https://prod.cursor.com/"),
            ] {
                let spec = find_spec(os, id).expect(id);
                assert!(matches!(plan_for(spec, os, &path), Plan::Manual(_)));
                let status = status_for(spec, os, &path);
                assert!(!status.can_auto_install, "{id} on {os:?}");
                assert_eq!(status.install_command_display, None);
                assert!(status
                    .manual_note
                    .is_some_and(|note| note.contains(official_site)));
                assert!(!automatic.iter().any(|spec| spec.id == id));
            }
        }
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
            let Plan::Manual(note) = plan_for(vibe, os, &path_of(&empty)) else {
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
        let single_provider =
            select_specs(Os::Linux, Some(&["codex-cli".to_string()]), &path).expect("valid id");
        assert_eq!(
            single_provider
                .iter()
                .map(|spec| spec.id)
                .collect::<Vec<_>>(),
            ["codex-cli"]
        );
        assert!(install_missing_dependencies(Some(vec![]))
            .expect("explicit empty selection")
            .is_empty());

        // Missing auto-installable provider CLIs must never be selected by default bulk install.
        let linux_automatic = select_specs(Os::Linux, None, &path).expect("automatic selection");
        assert!(linux_automatic.is_empty());

        // On macOS with Homebrew, npm, uv, and a bundled mars CLI available, default bulk
        // selection includes only missing auto-installable host prerequisites in catalog order,
        // excluding missing auto-installable provider CLIs and optional integrations.
        let mac_binaries = fake_bin_dir(&["brew", "npm", "uv"]);
        let mac_path = path_of(&mac_binaries);
        let bundled_probe = FakeHostProbe {
            mars_status: CliInstallStatus {
                platform: "macos".to_string(),
                bundled_binary_path: Some("/Applications/MARS.app/Contents/MacOS/mars".to_string()),
                bundled_available: true,
                install_target_path: Some("/home/example/.local/bin/mars".to_string()),
                installed_via_bundle: false,
                existing_non_bundle_binary: false,
                on_path: false,
                needs_shell_path_hint: false,
                shell_path_snippet: None,
                detail: "The bundled `mars` CLI is available.".to_string(),
            },
            ..FakeHostProbe::default()
        };

        let mac_statuses = statuses_with(Os::Mac, &mac_path, &bundled_probe);
        for excluded_id in [
            "vibe-cli",
            "claude-code",
            "codex-cli",
            "github-copilot",
            "github-cli",
            "gitlab-cli",
        ] {
            let status = mac_statuses
                .iter()
                .find(|status| status.id == excluded_id)
                .expect(excluded_id);
            assert!(!status.installed, "{excluded_id} should be missing");
            assert!(
                status.can_auto_install,
                "{excluded_id} should be auto-installable"
            );
        }

        let mac_automatic = select_specs_with(Os::Mac, None, &mac_path, &bundled_probe)
            .expect("mac automatic selection");
        assert_eq!(
            mac_automatic.iter().map(|spec| spec.id).collect::<Vec<_>>(),
            ["git", "mars", "node", "lima"]
        );

        let explicit_provider = select_specs_with(
            Os::Mac,
            Some(&["codex-cli".to_string()]),
            &mac_path,
            &bundled_probe,
        )
        .expect("explicit provider selection");
        assert_eq!(
            explicit_provider
                .iter()
                .map(|spec| spec.id)
                .collect::<Vec<_>>(),
            ["codex-cli"]
        );
    }

    #[test]
    fn npm_recipes_require_npm_even_when_homebrew_can_install_node() {
        let with_brew = fake_bin_dir(&["brew"]);
        let all = statuses(Os::Mac, &path_of(&with_brew));
        let node = all.iter().find(|s| s.id == "node").expect("node");
        assert!(node.can_auto_install && !node.installed);
        assert_eq!(
            node.install_command_display.as_deref(),
            Some("brew install node")
        );

        let with_npm = fake_bin_dir(&["brew", "node", "npm"]);
        for spec in catalog(Os::Mac).filter(|spec| matches!(spec.kind, InstallKind::NpmGlobal(_))) {
            let status = all.iter().find(|s| s.id == spec.id).expect(spec.id);
            assert!(!status.can_auto_install, "{}", spec.id);
            assert_eq!(status.manual_note.as_deref(), Some(NPM_PREREQUISITE_NOTE));
            let refreshed = status_for(spec, Os::Mac, &path_of(&with_npm));
            assert!(refreshed.can_auto_install, "{}", spec.id);
            assert!(refreshed.manual_note.is_none());
        }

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
    fn installer_group_dies_when_its_rust_parent_is_killed() {
        assert_parent_death_terminates_group(false);
    }

    #[cfg(unix)]
    #[test]
    fn installer_group_stays_guarded_after_installer_exits() {
        assert_parent_death_terminates_group(true);
    }

    #[cfg(unix)]
    fn assert_parent_death_terminates_group(installer_exited: bool) {
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::ExitStatusExt;

        let mut parent = installer_test_helper("supervise_installer_for_parent_death_test")
            .env(
                "MARS_INSTALLER_TEST_EXIT_FIRST",
                installer_exited.to_string(),
            )
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn installer parent");
        let stdout = parent.stdout.take().expect("piped parent stdout");
        let (sender, receiver) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut group = None;
        let mut ready = false;
        let mut phase_ready = !installer_exited;
        while group.is_none() || !ready || !phase_ready {
            let Ok(line) =
                receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            else {
                break;
            };
            if let Some(pid) = line.strip_prefix("installer group ") {
                group = pid.parse::<libc::pid_t>().ok().filter(|pid| *pid > 1);
            }
            ready |= line == "installer descendant ready";
            phase_ready |= line == "installer exit reported";
        }

        let killed = parent.kill();
        let status = parent.wait();
        // The descendant ignores TERM and inherits this pipe. EOF proves that
        // it stopped even on systems where an orphan can briefly be a zombie.
        let closed = matches!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        if let Some(group) = group.filter(|_| !closed) {
            // SAFETY: The helper reported the group of its own supervised child.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        drop(receiver);
        reader.join().expect("read helper output");
        assert!(
            group.is_some() && ready && phase_ready,
            "installer descendant did not start"
        );
        killed.expect("kill installer parent");
        assert_eq!(
            status.expect("reap installer parent").signal(),
            Some(libc::SIGKILL)
        );
        assert!(closed, "installer descendant survived parent SIGKILL");
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run as the disposable parent by installer_group_dies_when_its_rust_parent_is_killed"]
    fn supervise_installer_for_parent_death_test() {
        use std::io::Write;

        let exit_first = std::env::var("MARS_INSTALLER_TEST_EXIT_FIRST").expect("test mode");
        let script = r#"
            /bin/sh -c 'trap "" TERM; echo "installer descendant ready"; exec sleep 30' &
            if [ "$1" = false ]; then
                wait "$!"
            fi
        "#;
        let (mut command, mut containment) = supervised_command(
            Path::new("/bin/sh"),
            &[
                "-c".to_owned(),
                script.to_owned(),
                "installer-test".to_owned(),
                exit_first.to_owned(),
            ],
            OsStr::new("/usr/bin:/bin:/run/current-system/sw/bin"),
        )
        .expect("build supervised installer");
        let mut child = command
            .stdout(Stdio::inherit())
            .spawn()
            .expect("spawn installer");
        drop(command);
        let mut stdout = std::io::stdout();
        writeln!(stdout, "installer group {}", child.id()).expect("announce group");
        if exit_first == "true" {
            let mut status = String::new();
            containment
                .status_reader
                .read_to_string(&mut status)
                .expect("read installer exit code");
            assert_eq!(status, "0\n");
            writeln!(stdout, "installer exit reported").expect("announce exit");
        }
        child.wait().expect("wait for installer");
        drop(containment);
    }

    #[cfg(unix)]
    #[test]
    fn run_command_reports_missing_executable() {
        let outcome = run_command(
            Path::new("/nonexistent/installer"),
            &[],
            OsStr::new("/bin"),
            Duration::from_secs(1),
        );
        assert!(!outcome.success);
        assert_eq!(outcome.exit_code, Some(127));
        assert!(outcome.output.contains("/nonexistent/installer"));
    }

    #[test]
    fn git_macos_stub_is_rejected_and_install_plans_match_platform() {
        let stub_dir = fake_bin_dir(&["git"]);
        let real_dir = fake_bin_dir(&["git"]);
        let stub_git = stub_dir.path().join("git");
        let real_git = real_dir.path().join("git");
        let git_spec = find_spec(Os::Mac, "git").expect("git spec");
        assert_eq!(git_spec.category, DependencyCategory::HostPrerequisite);

        let stub_only_probe = FakeHostProbe {
            git_working: Box::new({
                let stub_git = stub_git.clone();
                move |candidate| candidate != stub_git
            }),
            ..FakeHostProbe::default()
        };

        // Stub-only PATH must NOT report Git as installed.
        let stub_status = status_for_with(git_spec, Os::Mac, &path_of(&stub_dir), &stub_only_probe);
        assert!(!stub_status.installed);
        assert_eq!(stub_status.resolved_path, None);

        // When a working git appears later in PATH, detection skips the stub and resolves it.
        let combined_path =
            std::env::join_paths([stub_dir.path(), real_dir.path()]).expect("join paths");
        let resolved_status = status_for_with(git_spec, Os::Mac, &combined_path, &stub_only_probe);
        assert!(resolved_status.installed);
        assert_eq!(
            resolved_status.resolved_path.as_deref(),
            Some(real_git.to_string_lossy().as_ref())
        );

        // macOS with Homebrew auto-installs via `brew install git`.
        let with_brew = fake_bin_dir(&["brew"]);
        let mac_brew = status_for(git_spec, Os::Mac, &path_of(&with_brew));
        assert!(mac_brew.can_auto_install);
        assert_eq!(
            mac_brew.install_command_display.as_deref(),
            Some("brew install git")
        );
        assert_eq!(mac_brew.manual_note, None);

        // macOS without Homebrew, Windows, and Linux provide clear manual instructions.
        let empty = fake_bin_dir(&[]);
        let mac_manual = status_for(git_spec, Os::Mac, &path_of(&empty));
        assert!(!mac_manual.can_auto_install);
        assert!(mac_manual
            .manual_note
            .as_deref()
            .is_some_and(|note| note.contains("https://git-scm.com/downloads")));

        let win_manual = status_for(git_spec, Os::Windows, &path_of(&empty));
        assert!(!win_manual.can_auto_install);
        assert!(win_manual.manual_note.as_deref().is_some_and(|note| {
            note.contains("winget install --id Git.Git -e")
                && note.contains("https://git-scm.com/downloads")
        }));

        let linux_manual = status_for(git_spec, Os::Linux, &path_of(&empty));
        assert!(!linux_manual.can_auto_install);
        assert!(linux_manual
            .manual_note
            .as_deref()
            .is_some_and(|note| note.contains("sudo apt install git")));
    }

    #[test]
    fn mars_bundled_auto_install_conflict_and_dev_fallback() {
        let empty = fake_bin_dir(&[]);
        let mars_spec = find_spec(Os::Mac, "mars").expect("mars spec");
        assert_eq!(mars_spec.category, DependencyCategory::HostPrerequisite);

        // 1. Bundled available, no conflicting binary -> auto-installable and included in bulk install.
        let bundled_probe = FakeHostProbe {
            mars_status: CliInstallStatus {
                platform: "macos".to_string(),
                bundled_binary_path: Some("/Applications/MARS.app/Contents/MacOS/mars".to_string()),
                bundled_available: true,
                install_target_path: Some("/home/example/.local/bin/mars".to_string()),
                installed_via_bundle: false,
                existing_non_bundle_binary: false,
                on_path: false,
                needs_shell_path_hint: false,
                shell_path_snippet: None,
                detail: "The bundled `mars` CLI is available.".to_string(),
            },
            ..FakeHostProbe::default()
        };
        let status = status_for_with(mars_spec, Os::Mac, &path_of(&empty), &bundled_probe);
        assert!(!status.installed);
        assert!(status.can_auto_install);
        assert!(!status.requires_replace_confirmation);
        assert_eq!(
            status.install_command_display.as_deref(),
            Some(MARS_BUNDLE_INSTALL_DISPLAY)
        );
        assert_eq!(status.manual_note, None);

        let bulk = select_specs_with(Os::Mac, None, &path_of(&empty), &bundled_probe)
            .expect("bulk selection");
        assert!(bulk.iter().any(|spec| spec.id == "mars"));

        let mut called = false;
        let result =
            install_bundled_mars(mars_spec, Os::Mac, &path_of(&empty), &bundled_probe, || {
                called = true;
                Ok(CliInstallStatus {
                    installed_via_bundle: true,
                    on_path: true,
                    detail: "The bundled `mars` CLI is installed and available on your PATH."
                        .to_string(),
                    ..bundled_probe.mars_status.clone()
                })
            });
        assert!(called);
        assert!(result.succeeded);
        assert!(result.installed_after);
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.command_display, MARS_BUNDLE_INSTALL_DISPLAY);
        assert_eq!(result.error, None);

        // 2. Existing non-bundle conflict -> requires_replace_confirmation, not auto-installed.
        let conflict_probe = FakeHostProbe {
            mars_status: CliInstallStatus {
                existing_non_bundle_binary: true,
                ..bundled_probe.mars_status.clone()
            },
            ..FakeHostProbe::default()
        };
        let conflict_status =
            status_for_with(mars_spec, Os::Mac, &path_of(&empty), &conflict_probe);
        assert!(!conflict_status.installed);
        assert!(!conflict_status.can_auto_install);
        assert!(conflict_status.requires_replace_confirmation);
        assert_eq!(
            conflict_status.manual_note.as_deref(),
            Some(MARS_REPLACE_CONFIRMATION_NOTE)
        );
        let bulk_conflict = select_specs_with(Os::Mac, None, &path_of(&empty), &conflict_probe)
            .expect("bulk selection");
        assert!(!bulk_conflict.iter().any(|spec| spec.id == "mars"));

        let conflict_result = install_bundled_mars(
            mars_spec,
            Os::Mac,
            &path_of(&empty),
            &conflict_probe,
            || panic!("installer must not run when replacement confirmation is required"),
        );
        assert!(!conflict_result.succeeded);
        assert!(!conflict_result.installed_after);
        assert_eq!(
            conflict_result.error.as_deref(),
            Some(MARS_REPLACE_CONFIRMATION_NOTE)
        );

        // 3. Dev mode (no bundled sidecar) -> manual nix/cargo fallback.
        let dev_status = status_for_with(
            mars_spec,
            Os::Linux,
            &path_of(&empty),
            &FakeHostProbe::default(),
        );
        assert!(!dev_status.installed);
        assert!(!dev_status.can_auto_install);
        assert!(!dev_status.requires_replace_confirmation);
        assert_eq!(
            dev_status.manual_note.as_deref(),
            Some(MARS_DEV_MANUAL_NOTE)
        );

        // 4. Already installed on PATH -> installed=true, resolved_path populated.
        let on_path_probe = FakeHostProbe {
            mars_status: CliInstallStatus {
                installed_via_bundle: true,
                on_path: true,
                ..bundled_probe.mars_status.clone()
            },
            ..FakeHostProbe::default()
        };
        let installed_status =
            status_for_with(mars_spec, Os::Mac, &path_of(&empty), &on_path_probe);
        assert!(installed_status.installed);
        assert!(!installed_status.requires_replace_confirmation);
        assert_eq!(
            installed_status.resolved_path.as_deref(),
            Some("/home/example/.local/bin/mars")
        );
    }

    #[test]
    fn optional_forge_integrations_excluded_from_bulk_install_and_map_auth_status() {
        let with_brew = fake_bin_dir(&["brew"]);
        let gh_spec = find_spec(Os::Mac, "github-cli").expect("github-cli");
        let glab_spec = find_spec(Os::Mac, "gitlab-cli").expect("gitlab-cli");
        assert_eq!(gh_spec.category, DependencyCategory::OptionalIntegration);
        assert_eq!(glab_spec.category, DependencyCategory::OptionalIntegration);

        // Auto-installable on macOS with Homebrew, but excluded from default bulk install.
        let gh_missing = status_for(gh_spec, Os::Mac, &path_of(&with_brew));
        let glab_missing = status_for(glab_spec, Os::Mac, &path_of(&with_brew));
        assert!(gh_missing.can_auto_install);
        assert_eq!(
            gh_missing.install_command_display.as_deref(),
            Some("brew install gh")
        );
        assert_eq!(gh_missing.connection_status, None);
        assert_eq!(gh_missing.connection_detail, None);
        assert!(glab_missing.can_auto_install);
        assert_eq!(
            glab_missing.install_command_display.as_deref(),
            Some("brew install glab")
        );
        assert_eq!(glab_missing.connection_status, None);
        assert_eq!(glab_missing.connection_detail, None);

        let automatic = select_specs(Os::Mac, None, &path_of(&with_brew)).expect("bulk selection");
        assert!(automatic.iter().any(|spec| spec.id == "git"));
        assert!(!automatic.iter().any(|spec| spec.id == "github-cli"));
        assert!(!automatic.iter().any(|spec| spec.id == "gitlab-cli"));

        // Explicitly requesting optional integrations works.
        let explicit = select_specs(
            Os::Mac,
            Some(&["github-cli".to_string(), "gitlab-cli".to_string()]),
            &path_of(&with_brew),
        )
        .expect("explicit selection");
        assert_eq!(
            explicit.iter().map(|spec| spec.id).collect::<Vec<_>>(),
            ["github-cli", "gitlab-cli"]
        );

        // Windows and Linux provide manual instructions.
        for os in [Os::Windows, Os::Linux] {
            let gh_manual = status_for(gh_spec, os, &path_of(&with_brew));
            assert!(!gh_manual.can_auto_install);
            assert!(gh_manual
                .manual_note
                .as_deref()
                .is_some_and(|note| note.contains("https://cli.github.com")));
            let glab_manual = status_for(glab_spec, os, &path_of(&with_brew));
            assert!(!glab_manual.can_auto_install);
            assert!(glab_manual
                .manual_note
                .as_deref()
                .is_some_and(|note| note.contains("https://gitlab.com/gitlab-org/cli")));
        }

        // Auth status mapping when installed.
        let with_forges = fake_bin_dir(&["gh", "glab"]);
        let connected_probe = FakeHostProbe {
            forge_auth: Box::new(|id, _| match id {
                "github-cli" => ForgeAuthState::Connected,
                _ => ForgeAuthState::NotSignedIn,
            }),
            ..FakeHostProbe::default()
        };
        let gh_connected =
            status_for_with(gh_spec, Os::Linux, &path_of(&with_forges), &connected_probe);
        assert!(gh_connected.installed);
        assert_eq!(gh_connected.connection_status.as_deref(), Some("connected"));
        assert_eq!(
            gh_connected.connection_detail.as_deref(),
            Some("Authenticated with GitHub")
        );

        let glab_signed_out = status_for_with(
            glab_spec,
            Os::Linux,
            &path_of(&with_forges),
            &connected_probe,
        );
        assert!(glab_signed_out.installed);
        assert_eq!(
            glab_signed_out.connection_status.as_deref(),
            Some("not-signed-in")
        );
        assert!(glab_signed_out
            .connection_detail
            .as_deref()
            .is_some_and(|detail| detail.contains("glab auth login")));

        // Verify camelCase serialization contract.
        let serialized = serde_json::to_value(&gh_connected).expect("serialize status");
        assert_eq!(serialized["category"], "optionalIntegration");
        assert_eq!(serialized["connectionStatus"], "connected");
        assert_eq!(serialized["connectionDetail"], "Authenticated with GitHub");
        assert_eq!(serialized["requiresReplaceConfirmation"], false);

        let missing_serialized = serde_json::to_value(&gh_missing).expect("serialize missing");
        assert!(missing_serialized.get("connectionStatus").is_none());
        assert!(missing_serialized.get("connectionDetail").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn live_forge_probe_never_leaks_stdout_or_stderr_tokens() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let write_script = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write script");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        };
        write_script(
            "gh",
            "#!/bin/sh\necho 'Token: ghp_FAKE_SECRET_TOKEN_0001'\necho 'stderr_secret_0002' >&2\nexit 0\n",
        );
        write_script(
            "glab",
            "#!/bin/sh\necho 'glpat-FAKE_SECRET_TOKEN_0003'\necho 'Not logged in' >&2\nexit 1\n",
        );

        let path = path_of(&dir);
        let gh_status = status_for_with(
            find_spec(Os::Linux, "github-cli").expect("gh"),
            Os::Linux,
            &path,
            &LiveHostProbe,
        );
        assert_eq!(gh_status.connection_status.as_deref(), Some("connected"));
        assert_eq!(
            gh_status.connection_detail.as_deref(),
            Some("Authenticated with GitHub")
        );
        let gh_json = serde_json::to_string(&gh_status).expect("json");
        assert!(!gh_json.contains("ghp_FAKE_SECRET_TOKEN_0001"));
        assert!(!gh_json.contains("stderr_secret_0002"));

        let glab_status = status_for_with(
            find_spec(Os::Linux, "gitlab-cli").expect("glab"),
            Os::Linux,
            &path,
            &LiveHostProbe,
        );
        assert_eq!(
            glab_status.connection_status.as_deref(),
            Some("not-signed-in")
        );
        let glab_json = serde_json::to_string(&glab_status).expect("json");
        assert!(!glab_json.contains("glpat-FAKE_SECRET_TOKEN_0003"));
    }
}
