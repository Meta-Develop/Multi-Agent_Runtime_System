//! Detection and user-PATH installation of the bundled `mars` CLI.
//!
//! The suite installers ship `mars` as a Tauri sidecar (`bundle.externalBin`), which
//! lands beside the desktop executable. This module reports whether that binary is
//! present and reachable from `PATH`, and can put it there without elevation:
//!
//! * Unix: an atomically-replaced symlink `~/.local/bin/mars` pointing at the
//!   bundled binary. An unrelated existing `mars` is never overwritten unless the
//!   caller explicitly confirms replacement.
//! * Windows: the bundled directory is added to the current user's `PATH`
//!   (HKCU `Environment\Path`) through PowerShell. The directory is handed over
//!   through an environment variable, never interpolated into the command line.
//!
//! Only the standard library is used. Core logic takes an explicit [`HostEnv`] so it
//! can be tested without touching the real home directory, `PATH` or registry.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Environment variable used to pass the install directory to PowerShell.
#[cfg_attr(not(windows), allow(dead_code))]
const INSTALL_DIR_ENV: &str = "MARS_INSTALL_DIR";

/// Adds `$env:MARS_INSTALL_DIR` to the user PATH when absent (case-insensitive,
/// trailing-backslash-insensitive). Reads the raw, unexpanded registry value so other
/// entries are preserved verbatim and writes it back as `REG_EXPAND_SZ` *first*.
/// `SetEnvironmentVariable('Path', ...)` is deliberately never used: it writes `REG_SZ`
/// and broadcasts synchronously, so Explorer would cache an unexpanded `PATH`. The
/// `WM_SETTINGCHANGE` broadcast is triggered afterwards by setting and clearing a
/// throwaway user variable. Contains no double quotes so it survives command-line quoting.
#[cfg_attr(not(windows), allow(dead_code))]
const ADD_TO_USER_PATH_SCRIPT: &str = r#"$ErrorActionPreference='Stop';$d=$env:MARS_INSTALL_DIR;if(!$d){exit 1};$n=$d.TrimEnd('\');$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true);$o=[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames;$c=[string]$k.GetValue('Path','',$o);$p=@($c.Split(';')|Where-Object{$_.Trim()});if($p|Where-Object{$_.Trim().TrimEnd('\') -ieq $n}){exit 0};$u=($p+$n) -join ';';$k.SetValue('Path',$u,'ExpandString');$k.Close();[Environment]::SetEnvironmentVariable('MARS_PATH_SYNC','1','User');[Environment]::SetEnvironmentVariable('MARS_PATH_SYNC',$null,'User')"#;

/// Platform-specific part of the user-facing status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    Macos,
    Linux,
    Windows,
}

impl Platform {
    fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    fn is_windows(self) -> bool {
        self == Self::Windows
    }

    fn binary_name(self) -> &'static str {
        if self.is_windows() {
            "mars.exe"
        } else {
            "mars"
        }
    }
}

/// Injectable view of the host: executable location, home, and `PATH` values.
#[derive(Debug, Clone, Default)]
struct HostEnv {
    exe_path: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    /// `PATH` of this process.
    path_env: Option<OsString>,
    /// Windows only: the persisted user `PATH`, which can be newer than this process.
    user_path: Option<OsString>,
    /// Linux only: where a distribution package installs `mars` system-wide.
    system_mars: Option<PathBuf>,
}

impl HostEnv {
    fn current(platform: Platform) -> Self {
        Self {
            exe_path: std::env::current_exe().ok(),
            home_dir: home_dir(platform),
            path_env: std::env::var_os("PATH"),
            user_path: read_user_path(),
            system_mars: (platform == Platform::Linux).then(|| PathBuf::from("/usr/bin/mars")),
        }
    }
}

fn home_dir(platform: Platform) -> Option<PathBuf> {
    let name = if platform.is_windows() {
        "USERPROFILE"
    } else {
        "HOME"
    };
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// What the UI needs to show and act on for the bundled `mars` CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliInstallStatus {
    /// `"macos"`, `"linux"` or `"windows"`.
    pub platform: String,
    pub bundled_binary_path: Option<String>,
    pub bundled_available: bool,
    /// Unix: `~/.local/bin/mars`. Windows: the bundled directory.
    pub install_target_path: Option<String>,
    pub installed_via_bundle: bool,
    pub existing_non_bundle_binary: bool,
    pub on_path: bool,
    pub needs_shell_path_hint: bool,
    pub shell_path_snippet: Option<String>,
    pub detail: String,
}

const SHELL_PATH_SNIPPET: &str = r#"export PATH="$HOME/.local/bin:$PATH""#;

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.is_file())
        .unwrap_or(false)
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

fn exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn resolves_to(path: &Path, expected: &Path) -> bool {
    match (fs::canonicalize(path), fs::canonicalize(expected)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn bundled_binary(platform: Platform, env: &HostEnv) -> Option<PathBuf> {
    let candidate = env
        .exe_path
        .as_deref()?
        .parent()?
        .join(platform.binary_name());
    is_regular_file(&candidate).then_some(candidate)
}

fn normalize_windows_dir(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn same_dir(platform: Platform, a: &Path, b: &Path) -> bool {
    if platform.is_windows() {
        normalize_windows_dir(a) == normalize_windows_dir(b)
    } else {
        a == b || resolves_to(a, b)
    }
}

/// Non-empty `PATH` entries from the process and, on Windows, the persisted user `PATH`.
fn path_dirs(platform: Platform, env: &HostEnv) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut sources = vec![env.path_env.as_ref()];
    if platform.is_windows() {
        sources.push(env.user_path.as_ref());
    }
    for source in sources.into_iter().flatten() {
        dirs.extend(std::env::split_paths(source).filter(|dir| !dir.as_os_str().is_empty()));
    }
    dirs
}

fn dir_in_path(platform: Platform, dirs: &[PathBuf], dir: &Path) -> bool {
    dirs.iter().any(|entry| same_dir(platform, entry, dir))
}

fn any_dir_has_mars(platform: Platform, dirs: &[PathBuf]) -> bool {
    dirs.iter()
        .any(|dir| dir.join(platform.binary_name()).is_file())
}

fn inspect(platform: Platform, env: &HostEnv) -> CliInstallStatus {
    let bundled = bundled_binary(platform, env);
    let dirs = path_dirs(platform, env);
    let mut status = CliInstallStatus {
        platform: platform.as_str().to_owned(),
        bundled_binary_path: bundled.as_deref().map(path_string),
        bundled_available: bundled.is_some(),
        install_target_path: None,
        installed_via_bundle: false,
        existing_non_bundle_binary: false,
        on_path: false,
        needs_shell_path_hint: false,
        shell_path_snippet: None,
        detail: String::new(),
    };

    if platform.is_windows() {
        let bundled_dir = bundled.as_deref().and_then(Path::parent);
        status.install_target_path = bundled_dir.map(path_string);
        status.installed_via_bundle =
            bundled_dir.is_some_and(|dir| dir_in_path(platform, &dirs, dir));
        status.on_path = status.installed_via_bundle || any_dir_has_mars(platform, &dirs);
    } else {
        let target = env
            .home_dir
            .as_deref()
            .map(|home| home.join(".local").join("bin").join("mars"));
        let link_installed = match (&target, &bundled) {
            (Some(target), Some(bundled)) => is_symlink(target) && resolves_to(target, bundled),
            _ => false,
        };
        let system_installed = match (&env.system_mars, &bundled) {
            (Some(system), Some(bundled)) => resolves_to(system, bundled),
            _ => false,
        };
        status.installed_via_bundle = link_installed || system_installed;
        status.existing_non_bundle_binary = target
            .as_deref()
            .is_some_and(|target| exists_no_follow(target) && !link_installed);
        let target_dir_on_path = target
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(|dir| dir_in_path(platform, &dirs, dir));
        status.on_path = target_dir_on_path || any_dir_has_mars(platform, &dirs);
        status.needs_shell_path_hint = link_installed && !target_dir_on_path;
        if status.needs_shell_path_hint {
            status.shell_path_snippet = Some(SHELL_PATH_SNIPPET.to_owned());
        }
        status.install_target_path = target.as_deref().map(path_string);
    }

    status.detail = describe(platform, &status);
    status
}

fn describe(platform: Platform, status: &CliInstallStatus) -> String {
    let text = if !status.bundled_available {
        "The bundled `mars` CLI was not found beside this app. Install MARS Desktop from the \
         full suite installer to get it."
    } else if status.installed_via_bundle && platform.is_windows() {
        "The bundled `mars` CLI directory is on your user PATH. Open a new terminal to use it."
    } else if status.installed_via_bundle && status.needs_shell_path_hint {
        "The bundled `mars` CLI is installed at ~/.local/bin/mars, but ~/.local/bin is not on \
         your PATH. Add it to your shell profile."
    } else if status.installed_via_bundle {
        "The bundled `mars` CLI is installed and available on your PATH."
    } else if status.existing_non_bundle_binary {
        "A different `mars` already exists at ~/.local/bin/mars. Replacing it needs your \
         confirmation."
    } else {
        "The bundled `mars` CLI is available. Install it to run `mars` from any terminal."
    };
    text.to_owned()
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Install the bundled CLI onto the user's `PATH` and return the refreshed status.
///
/// `update_user_path` performs the Windows user-`PATH` edit; it is injected so the
/// flow is testable on every platform.
fn install_with(
    platform: Platform,
    env: &HostEnv,
    replace_existing: bool,
    update_user_path: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<CliInstallStatus, String> {
    let bundled = bundled_binary(platform, env).ok_or_else(|| {
        "The bundled `mars` CLI was not found beside this app. Install MARS Desktop from the \
         full suite installer to get it."
            .to_owned()
    })?;
    if platform.is_windows() {
        let dir = bundled
            .parent()
            .ok_or_else(|| "The bundled `mars.exe` has no parent directory.".to_owned())?;
        update_user_path(dir)?;
        // This process keeps its start-up PATH, so reflect the edit that just succeeded.
        let mut refreshed = env.clone();
        let mut entries = refreshed
            .user_path
            .as_ref()
            .map(|value| std::env::split_paths(value).collect::<Vec<_>>())
            .unwrap_or_default();
        if !dir_in_path(platform, &entries, dir) {
            entries.push(dir.to_path_buf());
        }
        refreshed.user_path = std::env::join_paths(entries).ok();
        return Ok(inspect(platform, &refreshed));
    }
    if platform == Platform::Macos {
        refuse_unstable_macos_location(&bundled)?;
    }
    install_unix(env, &bundled, replace_existing)?;
    Ok(inspect(platform, env))
}

/// `true` when `path` lives on a mounted disk image or in a Gatekeeper App Translocation
/// sandbox. A symlink into either breaks as soon as the image is ejected or the app is
/// relaunched, so it must never be installed.
fn is_unstable_macos_location(path: &Path) -> bool {
    path.starts_with("/Volumes")
        || path
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation")
}

fn refuse_unstable_macos_location(bundled: &Path) -> Result<(), String> {
    let resolved = fs::canonicalize(bundled).unwrap_or_else(|_| bundled.to_path_buf());
    if is_unstable_macos_location(&resolved) {
        return Err(
            "MARS Desktop is running from a disk image or a temporary translocated location. \
             Move `MARS Desktop.app` into /Applications, open it from there, and install the \
             `mars` CLI again."
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(unix)]
fn install_unix(env: &HostEnv, bundled: &Path, replace_existing: bool) -> Result<(), String> {
    use std::os::unix::fs::{symlink, DirBuilderExt};

    let home = env
        .home_dir
        .as_deref()
        .ok_or_else(|| "Your home directory could not be determined.".to_owned())?;
    let dir = home.join(".local").join("bin");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&dir)
        .map_err(|error| format!("Could not create ~/.local/bin: {error}"))?;
    let target = dir.join("mars");
    // Link to the canonical location so the link survives path aliases.
    let link_to = fs::canonicalize(bundled).unwrap_or_else(|_| bundled.to_path_buf());

    if exists_no_follow(&target) {
        if is_symlink(&target) && resolves_to(&target, &link_to) {
            return Ok(());
        }
        if !replace_existing {
            return Err(
                "A different `mars` already exists at ~/.local/bin/mars. Confirm replacement to \
                 overwrite it with the bundled `mars` CLI."
                    .to_owned(),
            );
        }
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temp = dir.join(format!(".mars-install-{}-{nonce}", std::process::id()));
    symlink(&link_to, &temp)
        .map_err(|error| format!("Could not create the `mars` link in ~/.local/bin: {error}"))?;
    if let Err(error) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(format!(
            "Could not install `mars` into ~/.local/bin: {error}"
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn install_unix(_env: &HostEnv, _bundled: &Path, _replace_existing: bool) -> Result<(), String> {
    Err("Installing a symlink is not supported on this platform.".to_owned())
}

/// Add `dir` to the persisted user `PATH` without a visible console window.
#[cfg(windows)]
fn update_user_path(dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(system_tool("WindowsPowerShell\\v1.0\\powershell.exe")?)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ADD_TO_USER_PATH_SCRIPT,
        ])
        .env(INSTALL_DIR_ENV, dir)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("Could not start PowerShell to update PATH: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason: String = stderr.trim().chars().take(300).collect();
    Err(format!("Updating the user PATH failed: {reason}"))
}

#[cfg(not(windows))]
fn update_user_path(_dir: &Path) -> Result<(), String> {
    Err("Updating the user PATH is only supported on Windows.".to_owned())
}

/// Absolute path of a System32 tool. Fails closed: there is deliberately no fallback to a
/// bare executable name, which would be resolved through the (user-writable) `PATH`.
#[cfg(windows)]
fn system_tool(relative: &str) -> Result<PathBuf, String> {
    let root = ["SystemRoot", "WINDIR"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|root| root.is_absolute())
        .ok_or_else(|| {
            "Neither SystemRoot nor WINDIR is set, so the Windows system tools cannot be located."
                .to_owned()
        })?;
    let candidate = root.join("System32").join(relative);
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(format!(
            "The Windows system tool {} was not found.",
            candidate.display()
        ))
    }
}

/// Persisted user `PATH` (Windows). Read through `reg.exe` to avoid new dependencies.
#[cfg(windows)]
fn read_user_path() -> Option<OsString> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(system_tool("reg.exe").ok()?)
        .args(["query", "HKCU\\Environment", "/v", "Path"])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_reg_query_path(&String::from_utf8_lossy(&output.stdout)).map(OsString::from)
}

#[cfg(not(windows))]
fn read_user_path() -> Option<OsString> {
    None
}

/// Extract the `Path` value from `reg query HKCU\Environment /v Path` output.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn parse_reg_query_path(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some((name, rest)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        if !name.eq_ignore_ascii_case("Path") {
            continue;
        }
        let rest = rest.trim_start();
        let (kind, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if kind.starts_with("REG_") {
            return Some(value.trim().to_owned());
        }
    }
    None
}

/// Inspect the real host. Never modifies anything.
pub fn inspect_cli_install_status() -> CliInstallStatus {
    let platform = Platform::current();
    inspect(platform, &HostEnv::current(platform))
}

/// Install the bundled `mars` CLI for the current user.
///
/// An existing, unrelated `mars` at the install target is only replaced when
/// `replace_existing` is true.
pub fn install_bundled_cli(replace_existing: bool) -> Result<CliInstallStatus, String> {
    let platform = Platform::current();
    install_with(
        platform,
        &HostEnv::current(platform),
        replace_existing,
        &update_user_path,
    )
}

#[cfg(feature = "desktop")]
fn blocking_error(error: tauri::Error) -> crate::error::Error {
    crate::error::Error::Io(std::io::Error::other(error.to_string()))
}

/// Report whether the bundled `mars` CLI is present and on `PATH`.
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn cli_install_status() -> crate::error::Result<CliInstallStatus> {
    tauri::async_runtime::spawn_blocking(inspect_cli_install_status)
        .await
        .map_err(blocking_error)
}

/// Put the bundled `mars` CLI on the user's `PATH`.
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn install_bundled_cli_to_path(
    replace_existing: Option<bool>,
) -> crate::error::Result<CliInstallStatus> {
    let replace_existing = replace_existing.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || install_bundled_cli(replace_existing))
        .await
        .map_err(blocking_error)?
        .map_err(|message| crate::error::Error::Io(std::io::Error::other(message)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fixture {
        _root: tempfile::TempDir,
        app_dir: PathBuf,
        home: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let app_dir = root.path().join("app");
            let home = root.path().join("home");
            fs::create_dir_all(&app_dir).unwrap();
            fs::create_dir_all(&home).unwrap();
            fs::write(app_dir.join("mars-workbench"), b"gui").unwrap();
            Self {
                _root: root,
                app_dir,
                home,
            }
        }

        fn with_sidecar(self, name: &str) -> Self {
            fs::write(self.app_dir.join(name), b"cli").unwrap();
            self
        }

        fn env(&self, path: &[&Path]) -> HostEnv {
            HostEnv {
                exe_path: Some(self.app_dir.join("mars-workbench")),
                home_dir: Some(self.home.clone()),
                path_env: Some(std::env::join_paths(path).unwrap()),
                user_path: None,
                system_mars: None,
            }
        }

        fn local_bin(&self) -> PathBuf {
            self.home.join(".local").join("bin")
        }

        fn target(&self) -> PathBuf {
            self.local_bin().join("mars")
        }

        #[cfg(unix)]
        fn bundled(&self) -> PathBuf {
            fs::canonicalize(self.app_dir.join("mars")).unwrap()
        }
    }

    fn no_windows_update(_: &Path) -> Result<(), String> {
        panic!("the user PATH must only be edited on Windows");
    }

    #[test]
    fn reports_bundled_sidecar_beside_executable() {
        let fixture = Fixture::new().with_sidecar("mars");
        let status = inspect(Platform::Macos, &fixture.env(&[]));

        assert_eq!(status.platform, "macos");
        assert!(status.bundled_available);
        assert_eq!(
            status.bundled_binary_path.as_deref(),
            Some(path_string(&fixture.app_dir.join("mars")).as_str())
        );
        assert_eq!(
            status.install_target_path.as_deref(),
            Some(path_string(&fixture.target()).as_str())
        );
        assert!(!status.installed_via_bundle);
        assert!(!status.existing_non_bundle_binary);
        assert!(!status.on_path);
        assert!(!status.needs_shell_path_hint);
        assert_eq!(status.shell_path_snippet, None);
    }

    #[test]
    fn missing_sidecar_is_reported_and_install_refuses() {
        let fixture = Fixture::new();
        let env = fixture.env(&[]);
        let status = inspect(Platform::Linux, &env);
        assert!(!status.bundled_available);
        assert_eq!(status.bundled_binary_path, None);
        assert!(status.detail.contains("not found"));

        let error = install_with(Platform::Linux, &env, true, &no_windows_update).unwrap_err();
        assert!(error.contains("not found"), "{error}");
        assert!(!fixture.local_bin().exists(), "nothing may be created");
    }

    #[cfg(unix)]
    #[test]
    fn sidecar_that_is_a_symlink_is_not_trusted() {
        let fixture = Fixture::new();
        let elsewhere = fixture.home.join("elsewhere");
        fs::write(&elsewhere, b"other").unwrap();
        std::os::unix::fs::symlink(&elsewhere, fixture.app_dir.join("mars")).unwrap();
        let status = inspect(Platform::Linux, &fixture.env(&[]));
        assert!(!status.bundled_available);
    }

    #[cfg(unix)]
    #[test]
    fn install_creates_symlink_to_bundled_binary_and_hints_when_not_on_path() {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::new().with_sidecar("mars");
        let env = fixture.env(&[Path::new("/usr/bin")]);
        let status = install_with(Platform::Macos, &env, false, &no_windows_update).unwrap();

        assert!(is_symlink(&fixture.target()));
        assert_eq!(
            fs::canonicalize(fixture.target()).unwrap(),
            fixture.bundled()
        );
        let mode = fs::metadata(fixture.local_bin())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o700, 0o700);
        assert_eq!(mode & 0o022, 0, "must not be group/world writable");
        assert!(status.installed_via_bundle);
        assert!(!status.existing_non_bundle_binary);
        assert!(!status.on_path);
        assert!(status.needs_shell_path_hint);
        assert_eq!(
            status.shell_path_snippet.as_deref(),
            Some(r#"export PATH="$HOME/.local/bin:$PATH""#)
        );
        assert!(status.detail.contains("not on your PATH"));
    }

    #[cfg(unix)]
    #[test]
    fn no_hint_when_local_bin_is_on_path_even_with_trailing_slash() {
        let fixture = Fixture::new().with_sidecar("mars");
        let with_slash = PathBuf::from(format!("{}/", fixture.local_bin().display()));
        let env = fixture.env(&[Path::new("/usr/bin"), &with_slash]);
        let status = install_with(Platform::Linux, &env, false, &no_windows_update).unwrap();

        assert!(status.installed_via_bundle);
        assert!(status.on_path);
        assert!(!status.needs_shell_path_hint);
        assert_eq!(status.shell_path_snippet, None);
        assert!(status.detail.contains("available on your PATH"));
    }

    #[cfg(unix)]
    #[test]
    fn install_is_idempotent() {
        let fixture = Fixture::new().with_sidecar("mars");
        let env = fixture.env(&[]);
        let first = install_with(Platform::Linux, &env, false, &no_windows_update).unwrap();
        let link = fs::read_link(fixture.target()).unwrap();
        let second = install_with(Platform::Linux, &env, false, &no_windows_update).unwrap();

        assert_eq!(first, second);
        assert_eq!(fs::read_link(fixture.target()).unwrap(), link);
        let entries = fs::read_dir(fixture.local_bin()).unwrap().count();
        assert_eq!(entries, 1, "no temporary links may remain");
    }

    #[cfg(unix)]
    #[test]
    fn existing_foreign_binary_is_refused_without_confirmation() {
        let fixture = Fixture::new().with_sidecar("mars");
        fs::create_dir_all(fixture.local_bin()).unwrap();
        fs::write(fixture.target(), b"foreign").unwrap();
        let env = fixture.env(&[]);

        let status = inspect(Platform::Linux, &env);
        assert!(status.existing_non_bundle_binary);
        assert!(!status.installed_via_bundle);
        assert!(status.detail.contains("confirmation"));

        let error = install_with(Platform::Linux, &env, false, &no_windows_update).unwrap_err();
        assert!(error.contains("Confirm replacement"), "{error}");
        assert_eq!(fs::read(fixture.target()).unwrap(), b"foreign");
        assert!(!is_symlink(&fixture.target()));
        assert_eq!(fs::read_dir(fixture.local_bin()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn confirmed_replacement_atomically_swaps_in_the_bundled_link() {
        let fixture = Fixture::new().with_sidecar("mars");
        fs::create_dir_all(fixture.local_bin()).unwrap();
        fs::write(fixture.target(), b"foreign").unwrap();
        let env = fixture.env(&[]);

        let status = install_with(Platform::Linux, &env, true, &no_windows_update).unwrap();
        assert!(status.installed_via_bundle);
        assert!(!status.existing_non_bundle_binary);
        assert_eq!(
            fs::canonicalize(fixture.target()).unwrap(),
            fixture.bundled()
        );
        assert_eq!(fs::read_dir(fixture.local_bin()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_or_foreign_symlink_needs_confirmation_too() {
        let fixture = Fixture::new().with_sidecar("mars");
        fs::create_dir_all(fixture.local_bin()).unwrap();
        std::os::unix::fs::symlink(fixture.home.join("gone"), fixture.target()).unwrap();
        let env = fixture.env(&[]);

        assert!(inspect(Platform::Linux, &env).existing_non_bundle_binary);
        assert!(install_with(Platform::Linux, &env, false, &no_windows_update).is_err());
        assert!(install_with(Platform::Linux, &env, true, &no_windows_update).is_ok());
        assert_eq!(
            fs::canonicalize(fixture.target()).unwrap(),
            fixture.bundled()
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_at_target_fails_without_leaving_temporary_links() {
        let fixture = Fixture::new().with_sidecar("mars");
        fs::create_dir_all(fixture.target()).unwrap();
        let env = fixture.env(&[]);

        assert!(install_with(Platform::Linux, &env, true, &no_windows_update).is_err());
        assert!(fixture.target().is_dir());
        assert_eq!(fs::read_dir(fixture.local_bin()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn another_mars_on_path_counts_as_on_path_but_not_installed() {
        let fixture = Fixture::new().with_sidecar("mars");
        let other = fixture.home.join("other-bin");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("mars"), b"other").unwrap();
        let status = inspect(Platform::Linux, &fixture.env(&[&other]));

        assert!(status.on_path);
        assert!(!status.installed_via_bundle);
        assert!(!status.needs_shell_path_hint);
    }

    #[cfg(unix)]
    #[test]
    fn linux_system_package_binary_counts_as_installed() {
        let fixture = Fixture::new().with_sidecar("mars");
        let mut env = fixture.env(&[&fixture.app_dir]);
        env.system_mars = Some(fixture.app_dir.join("mars"));
        let status = inspect(Platform::Linux, &env);

        assert!(status.installed_via_bundle);
        assert!(status.on_path);
        assert!(!status.existing_non_bundle_binary);
        assert!(!status.needs_shell_path_hint);

        // A different file at the system location is not the bundle.
        let other = fixture.home.join("usr-bin-mars");
        fs::write(&other, b"other").unwrap();
        env.system_mars = Some(other);
        assert!(!inspect(Platform::Linux, &env).installed_via_bundle);
    }

    #[test]
    fn windows_status_is_installed_when_bundle_dir_is_on_path_ignoring_case_and_slash() {
        let fixture = Fixture::new().with_sidecar("mars.exe");
        let mut env = fixture.env(&[]);
        let status = inspect(Platform::Windows, &env);
        assert_eq!(status.platform, "windows");
        assert!(status.bundled_available);
        assert_eq!(
            status.install_target_path.as_deref(),
            Some(path_string(&fixture.app_dir).as_str())
        );
        assert!(!status.installed_via_bundle);
        assert!(!status.on_path);
        assert!(!status.needs_shell_path_hint);

        let shouting = PathBuf::from(format!(
            "{}/",
            fixture.app_dir.to_string_lossy().to_uppercase()
        ));
        env.user_path = Some(std::env::join_paths([&shouting]).unwrap());
        let status = inspect(Platform::Windows, &env);
        assert!(status.installed_via_bundle);
        assert!(status.on_path);
        assert!(!status.existing_non_bundle_binary);
    }

    #[test]
    fn windows_install_updates_user_path_for_bundle_dir_only() {
        let fixture = Fixture::new().with_sidecar("mars.exe");
        let env = fixture.env(&[]);
        let seen = RefCell::new(Vec::new());
        let status = install_with(Platform::Windows, &env, false, &|dir| {
            seen.borrow_mut().push(dir.to_path_buf());
            Ok(())
        })
        .unwrap();

        assert_eq!(*seen.borrow(), vec![fixture.app_dir.clone()]);
        assert!(status.installed_via_bundle);
        assert!(status.on_path);
    }

    #[test]
    fn windows_install_surfaces_updater_failure() {
        let fixture = Fixture::new().with_sidecar("mars.exe");
        let env = fixture.env(&[]);
        let error = install_with(Platform::Windows, &env, false, &|_| {
            Err("PATH is locked".to_owned())
        })
        .unwrap_err();
        assert_eq!(error, "PATH is locked");

        let missing = Fixture::new();
        assert!(install_with(Platform::Windows, &missing.env(&[]), false, &|_| Ok(())).is_err());
    }

    #[test]
    fn reg_query_output_is_parsed() {
        let output = "\r\nHKEY_CURRENT_USER\\Environment\r\n    Path    REG_EXPAND_SZ    C:\\Users\\me\\bin;%USERPROFILE%\\tools\r\n\r\n";
        assert_eq!(
            parse_reg_query_path(output).as_deref(),
            Some("C:\\Users\\me\\bin;%USERPROFILE%\\tools")
        );
        assert_eq!(
            parse_reg_query_path("    PATH    REG_SZ    C:\\x").as_deref(),
            Some("C:\\x")
        );
        assert_eq!(parse_reg_query_path("    Temp    REG_SZ    C:\\t"), None);
        assert_eq!(parse_reg_query_path(""), None);
    }

    #[test]
    fn powershell_script_is_command_line_safe_and_reads_the_environment() {
        assert!(!ADD_TO_USER_PATH_SCRIPT.contains('"'));
        assert!(ADD_TO_USER_PATH_SCRIPT.contains(&format!("$env:{INSTALL_DIR_ENV}")));
        assert!(ADD_TO_USER_PATH_SCRIPT.contains("DoNotExpandEnvironmentNames"));
        assert!(
            !ADD_TO_USER_PATH_SCRIPT.contains("SetEnvironmentVariable('Path'"),
            "SetEnvironmentVariable('Path') would write REG_SZ and cache an unexpanded PATH"
        );
        let write = ADD_TO_USER_PATH_SCRIPT
            .find("$k.SetValue('Path',$u,'ExpandString')")
            .expect("PATH must be written as REG_EXPAND_SZ");
        let close = ADD_TO_USER_PATH_SCRIPT.find("$k.Close()").unwrap();
        let broadcast = ADD_TO_USER_PATH_SCRIPT
            .find("SetEnvironmentVariable('MARS_PATH_SYNC','1','User')")
            .expect("the change must be broadcast through a throwaway variable");
        let cleanup = ADD_TO_USER_PATH_SCRIPT
            .find("SetEnvironmentVariable('MARS_PATH_SYNC',$null,'User')")
            .expect("the throwaway variable must be cleared");
        assert!(write < close && close < broadcast && broadcast < cleanup);
    }

    #[test]
    fn disk_image_and_translocated_locations_are_unstable() {
        assert!(is_unstable_macos_location(Path::new(
            "/Volumes/MARS Desktop/MARS Desktop.app/Contents/MacOS/mars"
        )));
        assert!(is_unstable_macos_location(Path::new(
            "/private/var/folders/ab/T/AppTranslocation/1234/d/MARS Desktop.app/Contents/MacOS/mars"
        )));
        assert!(!is_unstable_macos_location(Path::new(
            "/Applications/MARS Desktop.app/Contents/MacOS/mars"
        )));
        assert!(!is_unstable_macos_location(Path::new(
            "/Users/me/Volumes/app/mars"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn macos_install_from_translocated_app_is_refused_with_guidance() {
        let root = tempfile::tempdir().unwrap();
        let app_dir = root.path().join("AppTranslocation").join("1234").join("d");
        let home = root.path().join("home");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(app_dir.join("mars-workbench"), b"gui").unwrap();
        fs::write(app_dir.join("mars"), b"cli").unwrap();
        let env = HostEnv {
            exe_path: Some(app_dir.join("mars-workbench")),
            home_dir: Some(home.clone()),
            ..HostEnv::default()
        };

        let error = install_with(Platform::Macos, &env, true, &no_windows_update).unwrap_err();
        assert!(error.contains("/Applications"), "{error}");
        assert!(!home.join(".local").exists(), "nothing may be created");
    }

    #[test]
    fn status_serializes_with_camel_case_keys() {
        let fixture = Fixture::new().with_sidecar("mars");
        let json = serde_json::to_value(inspect(Platform::Linux, &fixture.env(&[]))).unwrap();
        for key in [
            "platform",
            "bundledBinaryPath",
            "bundledAvailable",
            "installTargetPath",
            "installedViaBundle",
            "existingNonBundleBinary",
            "onPath",
            "needsShellPathHint",
            "shellPathSnippet",
            "detail",
        ] {
            assert!(json.get(key).is_some(), "{key}");
        }
        let round: CliInstallStatus = serde_json::from_value(json).unwrap();
        assert!(round.bundled_available);
    }
}
