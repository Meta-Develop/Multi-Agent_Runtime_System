//! Read-only observations of the default Codex host prerequisites.

use std::{
    fmt::Display,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Result};
use serde::Serialize;

use crate::process_runner::STRICT_CONTAINMENT_HELPERS;

#[cfg(any(target_os = "macos", test))]
mod macos;

#[cfg(any(target_os = "windows", test))]
mod wsl;

/// Collection is separate from evaluation so tests need no host access.
struct Snapshot {
    linux: bool,
    repository: Result<PathBuf, String>,
    runtime_executable: Result<PathBuf, String>,
    catalog: Option<Check>,
    helpers_available: [bool; STRICT_CONTAINMENT_HELPERS.len()],
    delegated_cgroup: Result<PathBuf, String>,
    runtime_directory: Result<PathBuf, String>,
    storage: crate::host_storage::StorageReport,
    windows_wsl: Option<crate::host_storage::WslRoute>,
    macos_route: Option<crate::host_storage::MacOsRoute>,
    /// Present only when the tmux execution backend is explicitly enabled.
    execution_backend: Option<Check>,
}

fn collect(repo: &Path, bound: Option<&git2::Repository>) -> Snapshot {
    let repository = match bound {
        Some(open) => crate::artifacts::open_repo_root(open),
        None => crate::artifacts::discover_repo_root(repo),
    }
    .map_err(first_line_reason);
    let runtime_executable =
        crate::external_agent::resolve_trusted_system_codex_executable_for_catalog(repo)
            .map_err(first_line_reason);

    #[cfg(target_os = "linux")]
    let (helpers_available, delegated_cgroup, runtime_directory) = (
        STRICT_CONTAINMENT_HELPERS.map(|(name, candidates)| {
            crate::process_runner::trusted_system_executable(name, candidates).is_ok()
        }),
        collect_delegated_cgroup().map_err(first_line_reason),
        crate::process_runner::trusted_linux_runtime_root().map_err(first_line_reason),
    );
    #[cfg(not(target_os = "linux"))]
    let (helpers_available, delegated_cgroup, runtime_directory) = (
        [false; STRICT_CONTAINMENT_HELPERS.len()],
        Err("not checked on this platform".to_owned()),
        Err("not checked on this platform".to_owned()),
    );

    Snapshot {
        linux: cfg!(target_os = "linux"),
        repository,
        runtime_executable,
        catalog: collect_catalog(repo),
        helpers_available,
        delegated_cgroup,
        runtime_directory,
        storage: crate::host_storage::collect(repo, bound),
        windows_wsl: {
            #[cfg(target_os = "windows")]
            {
                Some(wsl::collect_native())
            }
            #[cfg(not(target_os = "windows"))]
            {
                None
            }
        },
        execution_backend: collect_execution_backend(),
        macos_route: {
            #[cfg(target_os = "macos")]
            {
                Some(macos::collect_native())
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        },
    }
}

/// Readiness of the opt-in tmux execution backend. The row exists only when
/// `MARS_EXECUTION_BACKEND=tmux` selects it, so the default doctor schema and
/// exit status do not depend on tmux being installed.
fn collect_execution_backend() -> Option<Check> {
    if std::env::var("MARS_EXECUTION_BACKEND").ok()?.as_str() != "tmux" {
        return None;
    }
    Some(match crate::execution_backend::tmux_readiness() {
        Ok(reason) => check("execution_backend_tmux", Status::Pass, &reason, ""),
        Err(error) => check(
            "execution_backend_tmux",
            Status::Fail,
            &first_line_reason(error),
            "install tmux 3.2 or newer (apt install tmux, brew install tmux) or set MARS_TMUX_BIN to its absolute path; unset MARS_EXECUTION_BACKEND to skip this check",
        ),
    })
}

pub(crate) fn collect_catalog(repo: &Path) -> Option<Check> {
    #[cfg(target_os = "linux")]
    {
        #[cfg(test)]
        if let Some(data) = CATALOG_DATA_DIR.with(|slot| slot.borrow().clone()) {
            return collect_catalog_snapshot(repo, &data);
        }
        let dirs = coding_agent_manager_lib::paths::project_dirs()?;
        collect_catalog_snapshot(repo, dirs.data_dir())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = repo;
        None
    }
}

#[cfg(target_os = "linux")]
fn collect_catalog_snapshot(repo: &Path, data_dir: &Path) -> Option<Check> {
    use coding_agent_manager_lib::{
        account_authority::StoredAccountRegistry,
        paths::stored_accounts_path,
        providers::{codex_cli::CodexCliAdapter, ProviderAdapter},
    };

    let read = || {
        let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
        let Some(account) = registry.selected_account_snapshot("codex-cli")? else {
            return Ok(None);
        };
        CodexCliAdapter::default()
            .with_data_dir(data_dir)
            .observe_models_for_account(&account)
            .map(Some)
    };
    let observation =
        match read() {
            Ok(Some(observation)) => observation,
            Ok(None) => return None,
            Err(_error) => return Some(check(
                "catalogs",
                Status::Warn,
                "managed Codex catalog unavailable; fetched_at=unknown; client_version=unknown",
                "inspect the managed account metadata and catalog file safety before refreshing",
            )),
        };
    let provenance = observation
        .content
        .as_ref()
        .and_then(|models| models.provenance.as_ref());
    Some(crate::codex_catalog::metadata_check(
        provenance.and_then(|source| source.fetched_at.as_deref()),
        provenance.and_then(|source| source.client_version.as_deref()),
        crate::codex_catalog::trusted_version(repo).as_deref(),
    ))
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static CATALOG_DATA_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_catalog_data_dir<T>(data_dir: &Path, body: impl FnOnce() -> T) -> T {
    struct Reset(Option<PathBuf>);
    impl Drop for Reset {
        fn drop(&mut self) {
            CATALOG_DATA_DIR.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _reset = Reset(CATALOG_DATA_DIR.with(|slot| slot.replace(Some(data_dir.to_path_buf()))));
    body()
}

#[cfg(target_os = "linux")]
pub(crate) fn collect_delegated_cgroup() -> std::io::Result<PathBuf> {
    use std::io::Read;

    const MAX_CGROUP_BYTES: u64 = 64 * 1024;
    let mut contents = String::new();
    std::fs::File::open("/proc/self/cgroup")?
        .take(MAX_CGROUP_BYTES + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_CGROUP_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cgroup membership exceeds the observation size limit",
        ));
    }
    let manager = crate::process_runner::delegated_systemd_user_manager_cgroup(&contents)?;
    let directory =
        Path::new("/sys/fs/cgroup").join(manager.strip_prefix("/").unwrap_or(manager.as_path()));
    if !directory.join("cgroup.controllers").is_file() || !directory.join("cgroup.kill").is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "systemd user manager cgroup {} does not expose cgroup v2 kill/verification controls",
                directory.display()
            ),
        ));
    }
    Ok(directory)
}

fn first_line_reason(error: impl Display) -> String {
    error
        .to_string()
        .lines()
        .next()
        .unwrap_or("unknown error")
        .to_owned()
}

fn one_line(value: &str) -> String {
    let mut result = String::new();
    for character in value.chars() {
        if character.is_control() || matches!(character, '\u{2028}' | '\u{2029}') {
            result.extend(character.escape_default());
        } else {
            result.push(character);
        }
    }
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Check {
    pub(crate) id: &'static str,
    pub(crate) status: Status,
    pub(crate) reason: String,
    pub(crate) remedy: &'static str,
}

pub(crate) fn check(id: &'static str, status: Status, reason: &str, remedy: &'static str) -> Check {
    Check {
        id,
        status,
        reason: one_line(reason),
        remedy: if status == Status::Pass {
            "none"
        } else {
            remedy
        },
    }
}

fn path_check(
    id: &'static str,
    observation: &Result<PathBuf, String>,
    description: &str,
    remedy: &'static str,
) -> Check {
    match observation {
        Ok(path) => check(
            id,
            Status::Pass,
            &format!("{description}: {}", path.display()),
            remedy,
        ),
        Err(error) => check(id, Status::Fail, &first_line_reason(error), remedy),
    }
}

#[derive(Debug, Serialize)]
struct Report {
    schema_version: u8,
    scope: &'static str,
    has_failures: bool,
    checks: Vec<Check>,
    storage: crate::host_storage::StorageReport,
    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    #[serde(skip_serializing_if = "Option::is_none")]
    lima_cam: Option<crate::macos_vm_cam::DoctorObservation>,
}

fn evaluate(snapshot: &Snapshot) -> Report {
    let mut checks = vec![
        check(
            "platform",
            if snapshot.linux {
                Status::Pass
            } else {
                Status::Fail
            },
            if snapshot.linux {
                "Linux"
            } else {
                "this platform is not Linux"
            },
            "use a Linux host with systemd and cgroup v2",
        ),
        path_check(
            "repository",
            &snapshot.repository,
            "Git checkout",
            "pass --repo pointing at a Git checkout owned by the current user",
        ),
        path_check(
            "runtime_executable",
            &snapshot.runtime_executable,
            "trusted Codex executable (file policy only)",
            "install a supported Codex at the trusted system location; PATH is not used",
        ),
    ];
    if snapshot.linux {
        let missing: Vec<_> = STRICT_CONTAINMENT_HELPERS
            .iter()
            .zip(snapshot.helpers_available)
            .filter_map(|((name, _), available)| (!available).then_some(*name))
            .collect();
        checks.push(check(
            "containment_helpers",
            if missing.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            &if missing.is_empty() {
                "all seven fixed-path helpers satisfy file policy".to_owned()
            } else {
                format!("missing trusted helpers: {}", missing.join(", "))
            },
            "provide root-owned, non-writable helpers at the fixed system paths",
        ));
        checks.push(path_check(
            "delegated_cgroup",
            &snapshot.delegated_cgroup,
            "delegated user manager cgroup with cgroup v2 controls",
            "run inside a delegated systemd user service on a cgroup v2 host",
        ));
        checks.push(path_check(
            "runtime_directory",
            &snapshot.runtime_directory,
            "private runtime directory",
            "use a session that provides a private /run/user/UID owned by the current user",
        ));
    } else {
        for id in [
            "containment_helpers",
            "delegated_cgroup",
            "runtime_directory",
        ] {
            checks.push(check(
                id,
                Status::Warn,
                "not checked on this platform",
                "verify separately",
            ));
        }
    }
    for (id, reason) in [
        (
            "runtime_contract",
            "not checked: the Codex version and protocol compatibility",
        ),
        (
            "live_qualification",
            "not checked: whether strict containment works for a real launch",
        ),
        (
            "authentication",
            "not checked: provider login and account authority",
        ),
        (
            "catalogs",
            "not checked: model catalogs and plan eligibility",
        ),
        (
            "launch_configuration",
            "not checked: custom runtime binaries, machine-global configuration and admission",
        ),
    ] {
        if id == "catalogs" {
            if let Some(catalog) = &snapshot.catalog {
                checks.push(catalog.clone());
                continue;
            }
        }
        checks.push(check(id, Status::Warn, reason, "verify separately"));
    }
    let mut storage = snapshot.storage.clone();
    if let Some(route) = snapshot.windows_wsl.as_ref().filter(|_| !snapshot.linux) {
        let wsl_checks = &route.checks;
        let blocked = wsl_checks.iter().any(|row| row.status == Status::Fail);
        let platform_reason = wsl_checks
            .iter()
            .filter(|row| {
                matches!(
                    row.id,
                    "wsl_distribution" | "wsl_mars_version" | "wsl_guest_probe"
                )
            })
            .map(|row| row.reason.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        checks[0] = check(
            "platform",
            if blocked { Status::Fail } else { Status::Warn },
            &format!("Windows WSL2 route: {platform_reason}; observations do not qualify supervised launches"),
            "resolve storage.observations.wsl_route diagnostics with scripts/wsl/mars-wsl-setup.ps1 -Check -Distro <name>; run matching Linux mars doctor and qualify containment inside a delegated systemd user service",
        );
        for (index, id) in [
            (2, "wsl_runtime_executable"),
            (3, "wsl_containment_helpers"),
            (4, "wsl_delegated_cgroup"),
            (5, "wsl_runtime_directory"),
            (7, "wsl_live_qualification"),
            (8, "wsl_authentication"),
        ] {
            if let Some(row) = wsl_checks.iter().find(|row| row.id == id) {
                checks[index] = check(checks[index].id, row.status, &row.reason, row.remedy);
            }
        }
        // These rows describe gates that read-only guest observations cannot qualify.
        for row in &mut checks[6..] {
            row.status = Status::Warn;
        }
        storage.checks[0] = check(
            "wsl_environment",
            checks[0].status,
            &checks[0].reason,
            checks[0].remedy,
        );
        // Keep the standard storage rows/schema stable while exposing the
        // actual selected guest's observations in both text and JSON output.
        for (storage_id, route_id) in [
            ("drvfs_permissions", "wsl_drvfs_mount_options"),
            ("wsl_root_budget", "wsl_root_budget"),
            ("lingering_footprints", "wsl_temp_inventory"),
        ] {
            if let Some(target) = storage.checks.iter_mut().find(|row| row.id == storage_id) {
                *target = match wsl_checks.iter().find(|row| row.id == route_id) {
                    Some(row) => check(storage_id, row.status, &row.reason, row.remedy),
                    None => check(storage_id, Status::Warn,
                        "unknown: selected WSL guest storage observation unavailable; no native Windows result substitutes for it",
                        "start the selected WSL2 distro explicitly and rerun matching mars doctor; no guest is started by doctor"),
                };
            }
        }
        storage.has_failures = storage.checks.iter().any(|row| row.status == Status::Fail);
        storage.observations.wsl_route = Some(route.clone());
    }
    if let Some(route) = snapshot.macos_route.as_ref().filter(|_| !snapshot.linux) {
        let helpers = route
            .trusted_helpers
            .iter()
            .map(|row| format!("{}={} ({})", row.id, row.status.as_str(), row.reason))
            .collect::<Vec<_>>()
            .join("; ");
        checks[0] = check(
            "platform",
            Status::Fail,
            &format!(
                "macOS arch={}; trusted git={} ({}); trusted gh={} ({}); helper file policy: {}; {}; interim routes: {}",
                route.arch,
                route.trusted_git.status.as_str(),
                route.trusted_git.reason,
                route.trusted_gh.status.as_str(),
                route.trusted_gh.reason,
                helpers,
                route.containment_status.reason,
                route
                    .interim_routes
                    .iter()
                    .map(|row| row.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            "set up an isolated Lima guest and run mars doctor from macOS, or run the entire workflow on a Linux coordinator with systemd and cgroup v2. Qualify the Linux route separately using \"Interim supported route\" in docs/qualification/macos.md. Use --ssh-trust only from a qualified Linux coordinator. Native macOS writable containment requires a reviewed Darwin backend",
        );
        storage.observations.macos_route = Some(route.clone());
    }
    checks.extend(snapshot.execution_backend.clone());
    Report {
        schema_version: 2,
        scope: "default_codex_host_prerequisites",
        has_failures: checks.iter().any(|check| check.status == Status::Fail)
            || storage.has_failures,
        checks,
        storage,
        #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
        lima_cam: None,
    }
}

fn render(report: &Report, json: bool, output: &mut impl Write) -> Result<()> {
    if json {
        let encoded = serde_json::to_vec(report)?;
        output.write_all(&encoded)?;
        writeln!(output)?;
    } else {
        writeln!(output, "default Codex host prerequisites")?;
        for check in &report.checks {
            writeln!(
                output,
                "{} {}: {}; remedy: {}",
                check.status.as_str(),
                check.id,
                check.reason,
                check.remedy
            )?;
        }
        writeln!(output, "storage and WSL diagnostics")?;
        for check in &report.storage.checks {
            writeln!(
                output,
                "{} {}: {}; remedy: {}",
                check.status.as_str(),
                check.id,
                check.reason,
                check.remedy
            )?;
        }
        let failures = report
            .checks
            .iter()
            .chain(&report.storage.checks)
            .filter(|check| check.status == Status::Fail)
            .count();
        writeln!(
            output,
            "{failures} FAIL rows; readiness incomplete: WARN rows were not checked"
        )?;
        #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
        if let Some(cam) = &report.lima_cam {
            writeln!(
                output,
                "Lima CAM metadata received for {} (binding {}, selection revision {}, catalog {}), execution support {:?}",
                cam.provider_id,
                cam.binding_sha256,
                cam.selection_revision,
                cam.catalog_sha256.as_deref().unwrap_or("unobserved"),
                cam.execution_support,
            )?;
            if let Some(state) = cam.host_broker_state {
                writeln!(
                    output,
                    "Lima CAM host relay custody {:?} (host signed in: {}, catalog observed: {}), guest relay route {}, VM execution {}",
                    state,
                    cam.host_signed_in,
                    cam.catalog_observed,
                    if cam.relay_route_ready {
                        "ready"
                    } else {
                        "unavailable"
                    },
                    if cam.vm_execution_ready {
                        "ready"
                    } else {
                        "not ready"
                    },
                )?;
            } else if cam.guest_login_required {
                writeln!(
                    output,
                    "Lima CAM execution state {:?}: not host-brokered; sign in to a separately authenticated, CAM-managed guest account; VM execution not ready",
                    cam.execution_state,
                )?;
            }
        }
    }
    Ok(())
}

fn write_report(snapshot: &Snapshot, json: bool, output: &mut impl Write) -> Result<()> {
    write_evaluated_report(&evaluate(snapshot), json, output)
}

fn write_evaluated_report(report: &Report, json: bool, output: &mut impl Write) -> Result<()> {
    render(report, json, output)?;
    output.flush()?;
    ensure!(
        !report.has_failures,
        "doctor found failing host prerequisites or storage diagnostics"
    );
    Ok(())
}

/// Guest exit reserved for an identity mismatch during setup doctor.
pub(crate) const EXIT_CHECKOUT_CHANGED: i32 = 119;

#[derive(Debug, thiserror::Error)]
#[error(
    "the checkout opened for doctor does not match the verified selection; nothing was recorded"
)]
struct CheckoutChanged;

fn open_bound_checkout(repo: &Path, expected: &str) -> Result<git2::Repository> {
    use anyhow::Context;

    let checkout = crate::first_run::checkout::open_exact(repo).context(CheckoutChanged)?;
    let actual = crate::first_run::checkout::identity(&checkout).context(CheckoutChanged)?;
    ensure!(actual == expected, CheckoutChanged);
    Ok(checkout)
}

pub(crate) fn run(repo: &Path, json: bool, expected: Option<&str>) -> Result<()> {
    let bound = bound_checkout_or_exit(repo, expected)?;
    write_report(&collect(repo, bound.as_ref()), json, &mut std::io::stdout())
}

fn bound_checkout_or_exit(repo: &Path, expected: Option<&str>) -> Result<Option<git2::Repository>> {
    match expected
        .map(|identity| open_bound_checkout(repo, identity))
        .transpose()
    {
        Ok(bound) => Ok(bound),
        Err(error) if error.is::<CheckoutChanged>() => {
            eprintln!("mars doctor: {error:#}");
            std::process::exit(EXIT_CHECKOUT_CHANGED);
        }
        Err(error) => Err(error),
    }
}

/// Renders the report for the verified checkout and returns the FAIL row IDs
/// so first-run setup can record an observed outcome.
pub(crate) fn report_bound_failures(
    repo: &Path,
    expected: &str,
    json: bool,
    output: &mut impl Write,
) -> Result<Vec<&'static str>> {
    let bound = open_bound_checkout(repo, expected)?;
    let report = evaluate(&collect(repo, Some(&bound)));
    render(&report, json, output)?;
    output.flush()?;
    Ok(failing_ids(&report))
}

fn failing_ids(report: &Report) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .chain(&report.storage.checks)
        .filter(|row| row.status == Status::Fail)
        .map(|row| row.id)
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn run_with_lima_cam_observation(
    repo: &Path,
    json: bool,
    expected: Option<&str>,
) -> Result<()> {
    let bound = bound_checkout_or_exit(repo, expected)?;
    let observation = crate::macos_vm_cam::read_doctor_observation(std::io::stdin().lock())?;
    let mut report = evaluate(&collect(repo, bound.as_ref()));
    report.lima_cam = Some(observation);
    write_evaluated_report(&report, json, &mut std::io::stdout())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_catalog_snapshot_never_migrates_or_creates_account_files() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("missing/data");
        with_catalog_data_dir(&data, || {
            assert!(collect_catalog(root.path()).is_none());
        });
        assert!(!root.path().join("missing").exists());

        std::fs::create_dir(data.parent().unwrap()).unwrap();
        std::fs::create_dir(&data).unwrap();
        with_catalog_data_dir(&data, || {
            assert!(collect_catalog(root.path()).is_none());
        });
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
        let metadata = data.join("stored-accounts.json");
        let v1 = br#"{"schemaVersion":1,"accounts":[]}"#;
        std::fs::write(&metadata, v1).unwrap();
        with_catalog_data_dir(&data, || {
            let mut snapshot = healthy_doctor_snapshot();
            snapshot.catalog = collect_catalog(root.path());
            assert_eq!(snapshot.catalog.as_ref().unwrap().status, Status::Warn);
            write_report(&snapshot, true, &mut Vec::new()).unwrap();
        });
        assert_eq!(std::fs::read(&metadata).unwrap(), v1);
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 1);
    }

    const DOCTOR_IDS: [&str; 11] = [
        "platform",
        "repository",
        "runtime_executable",
        "containment_helpers",
        "delegated_cgroup",
        "runtime_directory",
        "runtime_contract",
        "live_qualification",
        "authentication",
        "catalogs",
        "launch_configuration",
    ];

    #[test]
    fn failing_ids_cover_every_fail_row_for_setup_outcomes() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.repository = Err("not a Git checkout".into());
        snapshot.linux = false;
        let report = evaluate(&snapshot);
        let ids = failing_ids(&report);
        assert!(ids.contains(&"repository"), "{ids:?}");
        assert!(ids.contains(&"platform"), "{ids:?}");
        assert_eq!(report.has_failures, !ids.is_empty());
        let expected = report
            .checks
            .iter()
            .chain(&report.storage.checks)
            .filter(|row| row.status == Status::Fail)
            .count();
        assert_eq!(ids.len(), expected);
    }

    pub(super) fn healthy_doctor_snapshot() -> Snapshot {
        Snapshot {
            linux: true,
            repository: Ok(PathBuf::from("/checkout")),
            runtime_executable: Ok(PathBuf::from("/usr/bin/codex")),
            catalog: None,
            helpers_available: [true; STRICT_CONTAINMENT_HELPERS.len()],
            delegated_cgroup: Ok(PathBuf::from("/sys/fs/cgroup/user.slice/user@1000.service")),
            runtime_directory: Ok(PathBuf::from("/run/user/1000")),
            storage: crate::host_storage::not_checked(),
            windows_wsl: None,
            macos_route: None,
            execution_backend: None,
        }
    }

    pub(super) fn assert_report_contract(report: &Report) {
        let mut json = Vec::new();
        render(report, true, &mut json).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            json.as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "checks",
                "has_failures",
                "schema_version",
                "scope",
                "storage"
            ]
        );
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["scope"], "default_codex_host_prerequisites");
        let checks = json["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 11);
        assert_eq!(
            checks
                .iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            DOCTOR_IDS
        );
        assert!(checks[6..].iter().all(|row| row["status"] == "WARN"));
        let storage = json["storage"]["checks"].as_array().unwrap();
        assert_eq!(storage.len(), 10);
        assert_eq!(
            storage
                .iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            crate::host_storage::STORAGE_IDS
        );
        assert!(json["storage"]["observations"].is_object());
        assert_eq!(
            json["storage"]["has_failures"],
            storage.iter().any(|row| row["status"] == "FAIL")
        );
        assert_eq!(
            json["has_failures"],
            checks
                .iter()
                .chain(storage)
                .any(|row| row["status"] == "FAIL")
        );
        let mut text = Vec::new();
        render(report, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 24, "{text}");
        assert_eq!(lines[0], "default Codex host prerequisites");
        assert_eq!(lines[12], "storage and WSL diagnostics");
        for (row, line) in checks
            .iter()
            .zip(&lines[1..12])
            .chain(storage.iter().zip(&lines[13..23]))
        {
            assert_eq!(
                *line,
                format!(
                    "{} {}: {}; remedy: {}",
                    row["status"].as_str().unwrap(),
                    row["id"].as_str().unwrap(),
                    row["reason"].as_str().unwrap(),
                    row["remedy"].as_str().unwrap()
                )
            );
        }
    }

    #[cfg(unix)]
    pub(crate) fn evaluate_storage(storage: crate::host_storage::StorageReport) -> impl Serialize {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.storage = storage;
        evaluate(&snapshot)
    }

    #[test]
    fn doctor_tmux_backend_row_is_opt_in_and_failing_when_enabled_but_unusable() {
        let mut snapshot = healthy_doctor_snapshot();
        assert!(evaluate(&snapshot)
            .checks
            .iter()
            .all(|row| row.id != "execution_backend_tmux"));

        snapshot.execution_backend = Some(check(
            "execution_backend_tmux",
            Status::Pass,
            "tmux 3.6 at /usr/bin/tmux",
            "",
        ));
        let report = evaluate(&snapshot);
        let row = report.checks.last().unwrap();
        assert_eq!(row.id, "execution_backend_tmux");
        assert!(!report.has_failures);

        snapshot.execution_backend = Some(check(
            "execution_backend_tmux",
            Status::Fail,
            "tmux was not found",
            "install tmux",
        ));
        let report = evaluate(&snapshot);
        assert!(report.has_failures);
        let mut text = Vec::new();
        render(&report, false, &mut text).unwrap();
        assert!(String::from_utf8(text)
            .unwrap()
            .contains("FAIL execution_backend_tmux: tmux was not found; remedy: install tmux"));
    }

    #[test]
    fn doctor_all_pass_snapshot_has_fixed_rows_and_succeeds() {
        let snapshot = healthy_doctor_snapshot();
        let report = evaluate(&snapshot);
        assert_eq!(
            report
                .checks
                .iter()
                .map(|check| check.id)
                .collect::<Vec<_>>(),
            DOCTOR_IDS
        );
        assert!(!report.has_failures);
        for check in &report.checks[..6] {
            assert_eq!(check.status, Status::Pass);
            assert_eq!(check.remedy, "none");
        }
        for check in &report.checks[6..] {
            assert_eq!(check.status, Status::Warn);
            assert!(check.reason.starts_with("not checked:"));
            assert_eq!(check.remedy, "verify separately");
        }
        assert!(report.checks[1].reason.contains("/checkout"));
        assert!(report.checks[2].reason.contains("/usr/bin/codex"));
        assert!(report.checks[2].reason.contains("file policy only"));
        assert!(write_report(&snapshot, false, &mut Vec::new()).is_ok());
        assert!(write_report(&snapshot, true, &mut Vec::new()).is_ok());
    }

    #[test]
    fn managed_catalog_metadata_reuses_the_existing_text_and_json_row() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.catalog = Some(crate::codex_catalog::metadata_check(
            Some("2026-12-03T00:00:00Z"),
            Some("0.162.0"),
            Some("0.200.0"),
        ));
        let mut json = Vec::new();
        write_report(&snapshot, true, &mut json).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["checks"].as_array().unwrap().len(), DOCTOR_IDS.len());
        assert_eq!(json["checks"][9]["id"], "catalogs");
        assert_eq!(json["checks"][9]["status"], "WARN");
        let reason = json["checks"][9]["reason"].as_str().unwrap();
        for expected in [
            "fetched_at=2026-12-03T00:00:00Z",
            "client_version=0.162.0",
            "trusted_client_version=0.200.0",
            "client_version_status=stale_or_mismatched",
        ] {
            assert!(reason.contains(expected));
        }
        let mut text = Vec::new();
        write_report(&snapshot, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains(reason));
        assert_eq!(text.lines().count(), 24);
        assert!(!evaluate(&snapshot).has_failures);
    }

    #[test]
    fn doctor_each_blocker_renders_all_rows_before_error() {
        let remedies = [
            "use a Linux host with systemd and cgroup v2",
            "pass --repo pointing at a Git checkout owned by the current user",
            "install a supported Codex at the trusted system location; PATH is not used",
            "provide root-owned, non-writable helpers at the fixed system paths",
            "run inside a delegated systemd user service on a cgroup v2 host",
            "use a session that provides a private /run/user/UID owned by the current user",
        ];
        for (index, remedy) in remedies.into_iter().enumerate() {
            let mut snapshot = healthy_doctor_snapshot();
            match index {
                0 => snapshot.linux = false,
                1 => snapshot.repository = Err("repository unavailable".to_owned()),
                2 => snapshot.runtime_executable = Err("Codex unavailable".to_owned()),
                3 => snapshot.helpers_available[0] = false,
                4 => snapshot.delegated_cgroup = Err("no delegated cgroup".to_owned()),
                5 => snapshot.runtime_directory = Err("no private runtime root".to_owned()),
                _ => unreachable!(),
            }
            let report = evaluate(&snapshot);
            assert_eq!(report.checks.len(), 11);
            assert!(report.has_failures);
            assert_eq!(report.checks[index].status, Status::Fail);
            assert_eq!(report.checks[index].remedy, remedy);
            assert_eq!(
                report
                    .checks
                    .iter()
                    .filter(|check| check.status == Status::Fail)
                    .count(),
                1
            );
            let mut text = Vec::new();
            assert!(write_report(&snapshot, false, &mut text).is_err());
            let text = String::from_utf8(text).unwrap();
            assert_eq!(text.lines().count(), 24);
            assert!(
                text.ends_with("1 FAIL rows; readiness incomplete: WARN rows were not checked\n")
            );
            for (line, id) in text.lines().skip(1).take(11).zip(DOCTOR_IDS) {
                assert!(line.contains(&format!(" {id}: ")));
            }
            let mut json = Vec::new();
            assert!(write_report(&snapshot, true, &mut json).is_err());
            let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(json["has_failures"], true);
            assert_eq!(json["checks"].as_array().unwrap().len(), 11);
            assert_eq!(json["checks"][index]["status"], "FAIL");
        }
    }

    #[test]
    fn doctor_missing_helpers_are_named_in_launcher_order() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.helpers_available.fill(false);
        let report = evaluate(&snapshot);
        assert_eq!(report.checks[3].status, Status::Fail);
        assert_eq!(
            report.checks[3].reason,
            "missing trusted helpers: systemd-run, sh, systemctl, env, sleep, stat, findmnt"
        );
        snapshot.helpers_available = [true, false, true, false, true, true, false];
        assert_eq!(
            evaluate(&snapshot).checks[3].reason,
            "missing trusted helpers: sh, env, findmnt"
        );
    }

    #[test]
    fn doctor_non_linux_snapshot_skips_linux_checks() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.helpers_available.fill(false);
        snapshot.delegated_cgroup = Err("not available".to_owned());
        snapshot.runtime_directory = Err("not available".to_owned());
        let report = evaluate(&snapshot);
        assert_eq!(report.checks[0].status, Status::Fail);
        for check in &report.checks[3..6] {
            assert_eq!(check.status, Status::Warn);
            assert_eq!(check.reason, "not checked on this platform");
        }
    }

    #[test]
    fn doctor_json_has_exact_schema_and_matches_text_rows() {
        let snapshot = healthy_doctor_snapshot();
        assert_report_contract(&evaluate(&snapshot));
        let mut json = Vec::new();
        write_report(&snapshot, true, &mut json).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert!(json["storage"]["observations"].get("wsl_route").is_none());
        assert_eq!(
            json.as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "checks",
                "has_failures",
                "schema_version",
                "scope",
                "storage"
            ]
        );
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["scope"], "default_codex_host_prerequisites");
        assert_eq!(json["has_failures"], false);
        let mut text = Vec::new();
        write_report(&snapshot, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 24);
        assert_eq!(lines[0], "default Codex host prerequisites");
        assert_eq!(
            lines[23],
            "0 FAIL rows; readiness incomplete: WARN rows were not checked"
        );
        let checks = json["checks"].as_array().unwrap();
        assert_eq!(checks.len(), DOCTOR_IDS.len());
        for (index, check) in checks.iter().enumerate() {
            assert_eq!(
                check
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                ["id", "reason", "remedy", "status"]
            );
            assert_eq!(check["id"], DOCTOR_IDS[index]);
            let status = check["status"].as_str().unwrap();
            assert!(matches!(status, "PASS" | "WARN" | "FAIL"));
            assert_eq!(
                lines[index + 1],
                format!(
                    "{status} {}: {}; remedy: {}",
                    check["id"].as_str().unwrap(),
                    check["reason"].as_str().unwrap(),
                    check["remedy"].as_str().unwrap()
                )
            );
        }
        assert_eq!(lines[12], "storage and WSL diagnostics");
        let storage = json["storage"]["checks"].as_array().unwrap();
        assert_eq!(storage.len(), 10);
        for ((row, id), line) in storage
            .iter()
            .zip(crate::host_storage::STORAGE_IDS)
            .zip(&lines[13..23])
        {
            assert_eq!(row["id"], id);
            assert_eq!(
                *line,
                format!(
                    "{} {id}: {}; remedy: {}",
                    row["status"].as_str().unwrap(),
                    row["reason"].as_str().unwrap(),
                    row["remedy"].as_str().unwrap()
                )
            );
        }
    }

    #[test]
    fn doctor_reasons_escape_controls_and_errors_use_first_line() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.repository = Ok(PathBuf::from("/checkout\nline\t\u{1b}\r\u{2028}"));
        snapshot.runtime_executable = Err("unavailable\u{7}\nsecond error line".to_owned());
        let report = evaluate(&snapshot);
        assert_eq!(
            report.checks[1].reason,
            "Git checkout: /checkout\\nline\\t\\u{1b}\\r\\u{2028}"
        );
        assert_eq!(report.checks[2].reason, "unavailable\\u{7}");
        let mut text = Vec::new();
        assert!(write_report(&snapshot, false, &mut text).is_err());
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.lines().count(), 24);
        assert!(!text.contains("second error line"));
        assert!(report
            .checks
            .iter()
            .all(|check| !check.reason.chars().any(char::is_control)));
    }

    #[test]
    fn doctor_storage_failures_affect_exit_and_escape_reasons() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.storage.checks[3] = check(
            "drvfs_permissions",
            Status::Fail,
            "unsafe\nmode\t",
            "verify separately",
        );
        snapshot.storage.has_failures = true;
        let report = evaluate(&snapshot);
        assert!(report.has_failures);
        assert!(report.checks.iter().all(|c| c.status != Status::Fail));
        assert_eq!(report.storage.checks[3].reason, "unsafe\\nmode\\t");
        assert!(write_report(&snapshot, true, &mut Vec::new()).is_err());
        assert!(write_report(&snapshot, false, &mut Vec::new()).is_err());
    }

    #[test]
    fn doctor_run_does_not_modify_repository_entries_contents_or_mtimes() {
        use std::{collections::BTreeMap, fs, time::SystemTime};
        type Tree = BTreeMap<PathBuf, (bool, u64, SystemTime, Vec<u8>)>;
        fn tree(root: &Path, path: &Path, result: &mut Tree) {
            let metadata = fs::symlink_metadata(path).unwrap();
            result.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (
                    metadata.is_dir(),
                    metadata.len(),
                    metadata.modified().unwrap(),
                    if metadata.is_file() {
                        fs::read(path).unwrap()
                    } else {
                        Vec::new()
                    },
                ),
            );
            if metadata.is_dir() {
                for child in fs::read_dir(path).unwrap() {
                    tree(root, &child.unwrap().path(), result);
                }
            }
        }
        let temporary = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = temporary.path();
        {
            let repo = git2::Repository::init(root).unwrap();
            fs::write(root.join("tracked.txt"), "unchanged\n").unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("tracked.txt")).unwrap();
            index.write().unwrap();
        }
        fs::create_dir_all(root.join(".git/maco/state")).unwrap();
        fs::write(root.join(".git/maco/state/unrecovered-journal"), "preserve").unwrap();
        fs::create_dir_all(root.join(".worktrees/stale")).unwrap();
        fs::write(root.join(".worktrees/stale/.git"), "gitdir: missing\n").unwrap();
        let mut before = Tree::new();
        tree(root, root, &mut before);
        // Both output modes run even when host prerequisites fail.
        let _ = run(root, true, None);
        let _ = run(root, false, None);
        let mut after = Tree::new();
        tree(root, root, &mut after);
        assert_eq!(
            before, after,
            "doctor must not create locks, initialize state, recover journals or prune worktrees"
        );
    }

    #[test]
    fn macos_embedded_vm_observation_keeps_schema_v2_and_text_layout_intact() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.macos_route = Some(crate::host_storage::MacOsRoute {
            arch: "aarch64".to_owned(),
            trusted_git: check("trusted_git", Status::Pass, "/usr/bin/git", "remedy"),
            trusted_gh: check("trusted_gh", Status::Pass, "/opt/homebrew/bin/gh", "remedy"),
            trusted_helpers: vec![check("sh", Status::Pass, "/bin/sh", "remedy")],
            containment_status: check(
                "containment_status",
                Status::Fail,
                "MacOsHasNoReviewedProfile",
                "remedy",
            ),
            interim_routes: vec![check("linux_vm", Status::Warn, "unqualified", "remedy")],
            embedded_vm: Some(crate::host_storage::EmbeddedVmObservation {
                route_state: "not_provisioned",
                native_arch: "aarch64".to_owned(),
                translation: "native",
                hv_support: "supported",
                install_root: "absent",
                helper_identity: "absent",
                production_policy: "absent_denied",
                source_parity: "unknown",
                detail: "embedded VM root absent; offline inspection only".to_owned(),
            }),
        });
        let report = evaluate(&snapshot);
        assert_report_contract(&report);
        assert!(report.has_failures);
        let encoded = serde_json::to_value(&report).unwrap();
        assert_eq!(
            encoded["storage"]["observations"]["macos_route"]["embedded_vm"]["route_state"],
            "not_provisioned"
        );
    }

    #[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
    #[test]
    fn doctor_renders_structured_lima_cam_readiness_for_brokered_and_guest_login_providers() {
        use coding_agent_manager_lib::account_authority::vm_bridge::VmCamExecutionSupport;
        use coding_agent_manager_lib::account_authority::vm_relay::{
            VmExecutionState, VmHostBrokerState,
        };

        let digest = "a".repeat(64);
        let catalog_digest = "b".repeat(64);

        // 1. Host-brokered Claude Code: HostSignedIn vs VmExecutionReady.
        for (route_ready, expected_state, expected_vm_ready, expected_line) in [
            (
                false,
                VmExecutionState::HostSignedIn,
                false,
                "guest relay route unavailable, VM execution not ready",
            ),
            (
                true,
                VmExecutionState::VmExecutionReady,
                true,
                "guest relay route ready, VM execution ready",
            ),
        ] {
            let mut report = evaluate(&healthy_doctor_snapshot());
            report.lima_cam = Some(crate::macos_vm_cam::DoctorObservation {
                provider_id: "claude-code".into(),
                selection_revision: 4,
                binding_sha256: digest.clone(),
                catalog_sha256: Some(catalog_digest.clone()),
                catalog_observed: true,
                metadata_bridge_ready: true,
                execution_support: VmCamExecutionSupport::HostBrokerRequired,
                host_signed_in: true,
                guest_login_required: false,
                host_broker_state: Some(VmHostBrokerState::HostReady),
                execution_state: expected_state,
                relay_deadline_unix_millis: Some(1_800_000_000_000),
                relay_route_ready: route_ready,
                vm_execution_ready: expected_vm_ready,
            });
            let mut json = Vec::new();
            render(&report, true, &mut json).unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
            let cam = &parsed["lima_cam"];
            assert_eq!(cam["provider_id"], "claude-code");
            assert_eq!(cam["host_signed_in"], true);
            assert_eq!(cam["catalog_observed"], true);
            assert_eq!(cam["guest_login_required"], false);
            assert_eq!(cam["host_broker_state"], "host-ready");
            assert_eq!(cam["relay_route_ready"], route_ready);
            assert_eq!(cam["vm_execution_ready"], expected_vm_ready);
            assert_eq!(
                cam["execution_state"],
                if route_ready {
                    "vm-execution-ready"
                } else {
                    "host-signed-in"
                }
            );
            let mut text = Vec::new();
            render(&report, false, &mut text).unwrap();
            let text = String::from_utf8(text).unwrap();
            assert!(text.contains(expected_line), "{text}");
            assert!(text.contains("host signed in: true, catalog observed: true"));
        }

        // 2. Guest-login-required providers (including newly classified CAM providers).
        for provider in ["codex-cli", "antigravity-cli", "vibe-cli", "github-copilot"] {
            let mut report = evaluate(&healthy_doctor_snapshot());
            report.lima_cam = Some(crate::macos_vm_cam::DoctorObservation {
                provider_id: provider.into(),
                selection_revision: 2,
                binding_sha256: digest.clone(),
                catalog_sha256: None,
                catalog_observed: false,
                metadata_bridge_ready: true,
                execution_support: VmCamExecutionSupport::GuestLoginRequired,
                host_signed_in: false,
                guest_login_required: true,
                host_broker_state: None,
                execution_state: VmExecutionState::GuestLoginRequired,
                relay_deadline_unix_millis: None,
                relay_route_ready: false,
                vm_execution_ready: false,
            });
            let mut json = Vec::new();
            render(&report, true, &mut json).unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
            let cam = &parsed["lima_cam"];
            assert_eq!(cam["provider_id"], provider);
            assert_eq!(cam["host_signed_in"], false);
            assert_eq!(cam["catalog_observed"], false);
            assert_eq!(cam["guest_login_required"], true);
            assert!(cam["host_broker_state"].is_null());
            assert_eq!(cam["execution_state"], "guest-login-required");
            assert_eq!(cam["relay_route_ready"], false);
            assert_eq!(cam["vm_execution_ready"], false);
            let mut text = Vec::new();
            render(&report, false, &mut text).unwrap();
            let text = String::from_utf8(text).unwrap();
            assert!(
                text.contains("not host-brokered; sign in to a separately authenticated, CAM-managed guest account; VM execution not ready"),
                "{provider}: {text}"
            );
        }
    }
}
