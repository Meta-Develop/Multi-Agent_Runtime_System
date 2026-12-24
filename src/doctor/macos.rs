//! Offline file-policy observations only: no subprocesses, login, or launch qualification.
//! Compiled for tests on every target; only native collection depends on macOS.

use super::{check, one_line, Check, Status};
use crate::host_storage::{EmbeddedVmObservation, MacOsRoute};
use crate::merge::MacOsExecutableProvenance;
use crate::process_runner::MACOS_REQUIRED_CONTAINMENT_REFUSAL;

const TOOL_REMEDY: &str = "check the root-owned system entry or the root- or effective-user-owned entry under /opt/homebrew/bin or /usr/local/bin; group/world-writable paths are refused; PATH is not used";
const CONTAINMENT_REMEDY: &str =
    "run the entire workflow on a qualified Linux coordinator until a reviewed Darwin containment backend lands";
// Keep the combined text row bounded even when every tool observation needs escaping.
const MAX_OBSERVATION_CHARS: usize = 384;
const TOOLS: [&str; 7] = ["git", "gh", "sh", "env", "sleep", "stat", "codex"];

type ToolObservation = Result<(String, MacOsExecutableProvenance), String>;

/// Fixed-path presence of an interim-route tool. Doctor never runs or trusts it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteTool {
    Present(String),
    Absent,
    Unknown(String),
}

/// Injectable observations keep evaluation independent of the host and ambient PATH.
struct MacOsObservations {
    arch: String,
    tools: [ToolObservation; TOOLS.len()],
    limactl: RouteTool,
    orb: RouteTool,
    ssh: RouteTool,
    embedded_vm: Option<EmbeddedVmObservation>,
}

/// Stats the candidates in order, following symlinks. A later executable file
/// wins over an earlier entry that could not be classified.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn probe_route_tool(candidates: &[std::path::PathBuf]) -> RouteTool {
    use std::os::unix::fs::PermissionsExt;

    let mut unknown = None;
    for candidate in candidates {
        let problem = match std::fs::metadata(candidate) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {
                return RouteTool::Present(candidate.display().to_string());
            }
            Ok(_) => "not an executable regular file".to_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => error.to_string(),
        };
        unknown.get_or_insert_with(|| format!("{}: {problem}", candidate.display()));
    }
    unknown.map_or(RouteTool::Absent, RouteTool::Unknown)
}

fn bounded_one_line(value: &str) -> String {
    one_line(
        &value
            .chars()
            .take(MAX_OBSERVATION_CHARS)
            .collect::<String>(),
    )
}

fn route_tool_state(tool: &RouteTool) -> String {
    match tool {
        RouteTool::Present(path) => format!("present at {}", bounded_one_line(path)),
        RouteTool::Absent => "not found at fixed entries".to_owned(),
        RouteTool::Unknown(detail) => format!("unknown ({})", bounded_one_line(detail)),
    }
}

fn linux_vm_check(limactl: &RouteTool, orb: &RouteTool) -> Check {
    let vm_tool_present = [limactl, orb]
        .iter()
        .any(|tool| matches!(tool, RouteTool::Present(_)));
    let remedy = if vm_tool_present {
        "follow \"Interim supported route\", Option A, in docs/qualification/macos.md: provision an isolated Lima guest with the scripted setup, then run mars doctor from macOS. The manual Linux-only guest workflow is also documented"
    } else {
        "install Lima or OrbStack yourself, or use Option B; see \"Interim supported route\" in docs/qualification/macos.md. Other VM tools are not detected"
    };
    check(
        "linux_vm",
        Status::Warn,
        &format!(
            "Linux VM with systemd and cgroup v2; limactl: {}; orb: {} (presence only, not executed or trust-checked; VM, guest configuration and live containment not checked or qualified)",
            route_tool_state(limactl),
            route_tool_state(orb),
        ),
        remedy,
    )
}

fn remote_linux_check(ssh: &RouteTool) -> Check {
    check(
        "remote_linux_ssh_trust",
        Status::Warn,
        &format!(
            "--ssh-trust requires a qualified Linux coordinator. ssh client: {} (presence only; hosts, keys and reachability not checked). The remote Linux executor is candidate-only and still needs qualification",
            route_tool_state(ssh),
        ),
        "sign in to a Linux host and run the whole workflow there (Option B in docs/qualification/macos.md). Use --ssh-trust only from a qualified Linux coordinator; see docs/qualification/supervised-ssh.md",
    )
}

fn tool_check(id: &'static str, observation: &ToolObservation) -> Check {
    match observation {
        Ok((path, provenance)) => {
            let (status, description) = match provenance {
                MacOsExecutableProvenance::System => (Status::Pass, "root-owned system executable"),
                MacOsExecutableProvenance::Homebrew { user_owned: false } => {
                    (Status::Pass, "root-owned Homebrew executable and path components")
                }
                MacOsExecutableProvenance::Homebrew { user_owned: true } => (
                    Status::Warn,
                    "Homebrew executable has an effective-user-owned path component. Unix mode bits permit no group or other writes to the file or directories",
                ),
            };
            check(
                id,
                status,
                &format!(
                    "{description} (file policy only): {}",
                    bounded_one_line(path)
                ),
                TOOL_REMEDY,
            )
        }
        Err(error) => check(id, Status::Fail, &bounded_one_line(error), TOOL_REMEDY),
    }
}

fn evaluate(observations: &MacOsObservations) -> MacOsRoute {
    let [git, gh, sh, env, sleep, stat, codex] = &observations.tools;
    MacOsRoute {
        arch: bounded_one_line(&observations.arch),
        trusted_git: tool_check("trusted_git", git),
        trusted_gh: tool_check("trusted_gh", gh),
        trusted_helpers: vec![
            tool_check("sh", sh),
            tool_check("env", env),
            tool_check("sleep", sleep),
            tool_check("stat", stat),
            tool_check("codex", codex),
        ],
        containment_status: check(
            "containment_status",
            Status::Fail,
            MACOS_REQUIRED_CONTAINMENT_REFUSAL,
            CONTAINMENT_REMEDY,
        ),
        interim_routes: vec![
            linux_vm_check(&observations.limactl, &observations.orb),
            remote_linux_check(&observations.ssh),
        ],
        embedded_vm: observations
            .embedded_vm
            .as_ref()
            .map(|obs| EmbeddedVmObservation {
                route_state: obs.route_state,
                native_arch: bounded_one_line(&obs.native_arch),
                translation: obs.translation,
                hv_support: obs.hv_support,
                install_root: obs.install_root,
                helper_identity: obs.helper_identity,
                production_policy: obs.production_policy,
                source_parity: obs.source_parity,
                detail: bounded_one_line(&obs.detail),
            }),
    }
}

#[cfg(target_os = "macos")]
pub(super) fn collect_native() -> MacOsRoute {
    const LIMACTL: [&str; 2] = ["/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"];
    const ORB: [&str; 3] = [
        "/opt/homebrew/bin/orb",
        "/usr/local/bin/orb",
        "/Applications/OrbStack.app/Contents/MacOS/bin/orb",
    ];
    const SSH: [&str; 1] = ["/usr/bin/ssh"];
    let probe = |candidates: &[&str]| {
        probe_route_tool(
            &candidates
                .iter()
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>(),
        )
    };

    evaluate(&MacOsObservations {
        arch: std::env::consts::ARCH.to_owned(),
        tools: TOOLS.map(|name| {
            crate::merge::resolve_macos_trusted_executable(name)
                .map(|(path, provenance)| (path.to_string_lossy().into_owned(), provenance))
                .map_err(|error| error.to_string())
        }),
        limactl: probe(&LIMACTL),
        orb: probe(&ORB),
        ssh: probe(&SSH),
        embedded_vm: Some(crate::darwin_vm::preflight::collect_offline_observation_native()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::tests::{assert_report_contract, healthy_doctor_snapshot};

    fn healthy_observations(arch: &str) -> MacOsObservations {
        MacOsObservations {
            arch: arch.to_owned(),
            tools: TOOLS.map(|name| {
                let (path, provenance) = match name {
                    "sh" => (format!("/bin/{name}"), MacOsExecutableProvenance::System),
                    _ => (
                        format!("/usr/bin/{name}"),
                        MacOsExecutableProvenance::System,
                    ),
                };
                Ok((path, provenance))
            }),
            limactl: RouteTool::Present("/opt/homebrew/bin/limactl".into()),
            orb: RouteTool::Present("/usr/local/bin/orb".into()),
            ssh: RouteTool::Present("/usr/bin/ssh".into()),
            embedded_vm: None,
        }
    }

    fn macos_snapshot(observations: &MacOsObservations) -> crate::doctor::Snapshot {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        snapshot.macos_route = Some(evaluate(observations));
        snapshot
    }

    fn assert_no_control_characters(value: &serde_json::Value) {
        match value {
            serde_json::Value::String(text) => assert!(
                !text
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "unsanitized observation: {text:?}"
            ),
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_control_characters(item);
                }
            }
            serde_json::Value::Object(fields) => {
                for value in fields.values() {
                    assert_no_control_characters(value);
                }
            }
            _ => {}
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_collection_reports_darwin_admission_and_architecture() {
        let route = collect_native();
        assert_eq!(route.arch, std::env::consts::ARCH);
        assert!(route.embedded_vm.is_some());
        assert_eq!(route.containment_status.status, Status::Fail);
        assert_eq!(
            route.containment_status.reason,
            MACOS_REQUIRED_CONTAINMENT_REFUSAL,
        );
        assert_eq!(
            route
                .interim_routes
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            ["linux_vm", "remote_linux_ssh_trust"]
        );
    }

    #[test]
    fn healthy_tools_never_admit_local_macos_writable_runtime() {
        for arch in ["aarch64", "x86_64"] {
            let snapshot = macos_snapshot(&healthy_observations(arch));
            let report = crate::doctor::evaluate(&snapshot);
            assert_report_contract(&report);
            let route = report.storage.observations.macos_route.as_ref().unwrap();
            assert_eq!(route.arch, arch);
            assert_eq!(route.trusted_git.status, Status::Pass);
            assert_eq!(route.trusted_gh.status, Status::Pass);
            assert_eq!(
                route
                    .trusted_helpers
                    .iter()
                    .map(|row| row.id)
                    .collect::<Vec<_>>(),
                ["sh", "env", "sleep", "stat", "codex"]
            );
            assert!(route
                .trusted_helpers
                .iter()
                .all(|row| row.status == Status::Pass));
            assert!(route.trusted_git.reason.contains("file policy only"));
            assert!(route.trusted_gh.reason.contains("file policy only"));
            assert_eq!(route.containment_status.status, Status::Fail);
            assert!(route
                .containment_status
                .reason
                .contains("MacOsHasNoReviewedProfile"));
            assert!(report.has_failures);
            assert_eq!(report.checks[0].status, Status::Fail);
            for expected in [
                arch,
                "trusted git=PASS",
                "trusted gh=PASS",
                "refused before spawn",
            ] {
                assert!(report.checks[0].reason.contains(expected));
            }
            // A tool file-policy success cannot qualify protocols, accounts, or launches.
            assert!(report.checks[6..]
                .iter()
                .all(|row| row.status == Status::Warn));
            for json in [false, true] {
                assert!(crate::doctor::write_report(&snapshot, json, &mut Vec::new()).is_err());
            }
        }
    }

    #[test]
    fn user_owned_homebrew_tools_warn_in_json_and_text() {
        let mut observations = healthy_observations("aarch64");
        for (index, name) in [(0, "git"), (1, "gh"), (6, "codex")] {
            observations.tools[index] = Ok((
                format!("/opt/homebrew/Cellar/{name}/1/bin/{name}"),
                MacOsExecutableProvenance::Homebrew { user_owned: true },
            ));
        }
        let report = crate::doctor::evaluate(&macos_snapshot(&observations));
        assert_report_contract(&report);
        let route = report.storage.observations.macos_route.as_ref().unwrap();
        let warning = "Homebrew executable has an effective-user-owned path component";
        for row in [
            &route.trusted_git,
            &route.trusted_gh,
            &route.trusted_helpers[4],
        ] {
            assert_eq!(row.status, Status::Warn);
            assert!(row.reason.contains(warning));
        }
        let mut text = Vec::new();
        crate::doctor::render(&report, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        for name in ["git", "gh", "codex"] {
            assert!(text.contains(&format!("{name}=WARN ({warning}")));
        }
        let json = serde_json::to_value(&report).unwrap();
        let json_route = &json["storage"]["observations"]["macos_route"];
        assert_eq!(json_route["trusted_git"]["status"], "WARN");
        assert_eq!(json_route["trusted_helpers"][4]["status"], "WARN");
        assert_eq!(route.containment_status.status, Status::Fail);
        assert_eq!(
            route.containment_status.reason,
            MACOS_REQUIRED_CONTAINMENT_REFUSAL
        );
        assert!(report.has_failures);
    }

    #[test]
    fn missing_or_untrusted_tools_are_reported_independently() {
        for (git_missing, gh_missing) in [(true, false), (false, true), (true, true)] {
            let mut observations = healthy_observations("aarch64");
            if git_missing {
                observations.tools[0] = Err("no trusted git at fixed system entries".into());
            }
            if gh_missing {
                observations.tools[1] = Err("gh refused: unsafe owner or mode".into());
            }
            let report = crate::doctor::evaluate(&macos_snapshot(&observations));
            assert_report_contract(&report);
            let route = report.storage.observations.macos_route.as_ref().unwrap();
            for (row, missing) in [
                (&route.trusted_git, git_missing),
                (&route.trusted_gh, gh_missing),
            ] {
                assert_eq!(
                    row.status,
                    if missing { Status::Fail } else { Status::Pass }
                );
                if missing {
                    assert!(row.remedy.contains("root-owned"));
                    assert!(row.remedy.contains("PATH is not used"));
                    assert!(report.checks[0].reason.contains(&row.reason));
                }
            }
            assert_eq!(report.checks[0].status, Status::Fail);
        }
    }

    #[test]
    fn interim_routes_are_guidance_without_live_qualification() {
        let report = crate::doctor::evaluate(&macos_snapshot(&healthy_observations("aarch64")));
        let route = report.storage.observations.macos_route.as_ref().unwrap();
        assert_eq!(
            route
                .interim_routes
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            ["linux_vm", "remote_linux_ssh_trust"]
        );
        assert!(route
            .interim_routes
            .iter()
            .all(|row| row.status == Status::Warn));
        for expected in [
            "Linux VM",
            "systemd",
            "cgroup v2",
            "--ssh-trust",
            "still needs qualification",
        ] {
            assert!(report.checks[0].reason.contains(expected));
        }
        let ssh_route = &route.interim_routes[1];
        assert!(ssh_route.reason.contains("qualified Linux coordinator"));
        assert!(ssh_route.remedy.contains("qualified Linux coordinator"));
        assert!(report.checks[0]
            .remedy
            .contains("entire workflow on a Linux coordinator"));
        assert!(report.checks[0].remedy.contains("reviewed Darwin backend"));
        assert!(report.checks[0]
            .remedy
            .contains("Qualify the Linux route separately"));
        assert!(report.checks[0].remedy.contains("Interim supported route"));
        for row in &route.interim_routes {
            assert!(row.remedy.contains("docs/qualification/macos.md"));
        }
    }

    #[test]
    fn interim_routes_report_present_tools_as_unqualified() {
        let report = crate::doctor::evaluate(&macos_snapshot(&healthy_observations("aarch64")));
        let route = report.storage.observations.macos_route.as_ref().unwrap();
        let [vm, ssh] = route.interim_routes.as_slice() else {
            panic!("expected two interim routes");
        };
        assert_eq!(vm.status, Status::Warn);
        assert_eq!(ssh.status, Status::Warn);
        for expected in [
            "limactl: present at /opt/homebrew/bin/limactl",
            "orb: present at /usr/local/bin/orb",
            "not executed",
            "not checked or qualified",
        ] {
            assert!(vm.reason.contains(expected), "{}", vm.reason);
        }
        for expected in [
            "ssh client: present at /usr/bin/ssh",
            "hosts, keys and reachability not checked",
            "still needs qualification",
        ] {
            assert!(ssh.reason.contains(expected), "{}", ssh.reason);
        }
        assert!(vm.remedy.contains("Option A"));
        assert_eq!(route.containment_status.status, Status::Fail);

        // One VM tool is enough to point at Option A.
        let mut observations = healthy_observations("aarch64");
        observations.limactl = RouteTool::Absent;
        let route = evaluate(&observations);
        assert!(route.interim_routes[0].remedy.contains("Option A"));
    }

    #[test]
    fn interim_routes_report_absent_and_unknown_tools_distinctly() {
        for (tool, expected) in [
            (RouteTool::Absent, "not found at fixed entries"),
            (
                RouteTool::Unknown("/fixed/tool: permission denied".into()),
                "unknown (/fixed/tool: permission denied)",
            ),
        ] {
            let mut observations = healthy_observations("aarch64");
            observations.limactl = tool.clone();
            observations.orb = tool.clone();
            observations.ssh = tool;
            let route = evaluate(&observations);
            let [vm, ssh] = route.interim_routes.as_slice() else {
                panic!("expected two interim routes");
            };
            for name in ["limactl", "orb"] {
                assert!(vm.reason.contains(&format!("{name}: {expected}")));
            }
            assert!(ssh.reason.contains(&format!("ssh client: {expected}")));
            for row in [vm, ssh] {
                assert_eq!(row.status, Status::Warn);
                assert!(!row.reason.contains("not installed"));
            }
            assert!(vm.remedy.starts_with("install Lima or OrbStack yourself"));
            assert!(vm.remedy.contains("Other VM tools are not detected"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn route_tool_probe_distinguishes_present_absent_unknown() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::Path;

        let write = |path: &Path, mode: u32| {
            std::fs::write(path, b"fixture").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let present = |path: &Path| RouteTool::Present(path.display().to_string());
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let executable = temp.path().join("executable");
        let target = outside.path().join("target");
        let link = temp.path().join("link");
        let dangling = temp.path().join("dangling");
        let plain = temp.path().join("plain");
        write(&executable, 0o700);
        write(&target, 0o700);
        write(&plain, 0o600);
        symlink(&target, &link).unwrap();
        symlink(temp.path().join("missing"), &dangling).unwrap();

        assert_eq!(
            probe_route_tool(std::slice::from_ref(&executable)),
            present(&executable)
        );
        assert_eq!(
            probe_route_tool(std::slice::from_ref(&link)),
            present(&link)
        );
        assert_eq!(
            probe_route_tool(std::slice::from_ref(&dangling)),
            RouteTool::Absent
        );
        assert!(matches!(
            probe_route_tool(&[plain.clone(), dangling]),
            RouteTool::Unknown(detail) if detail.starts_with(&plain.display().to_string())
        ));
        assert_eq!(
            probe_route_tool(&[plain, executable.clone()]),
            present(&executable)
        );
    }

    #[test]
    fn macos_schema_v2_and_text_remain_bounded_and_sanitized() {
        let mut observations = healthy_observations("aarch64\n\r\t\0\u{1b}\u{2028}\u{2029}");
        observations.tools[0] = Ok((
            "/usr/bin/git\n\r\t\0\u{1b}".into(),
            MacOsExecutableProvenance::System,
        ));
        observations.tools[1] = Err("unsafe\n\r\t\0\u{1b}\u{2028}\u{2029}".repeat(2048));
        for observation in &mut observations.tools[2..] {
            *observation = Err("\n\r\t\0\u{1b}\u{2028}\u{2029}".repeat(2048));
        }
        let hostile = "\n\r\t\0\u{1b}\u{2028}\u{2029}".repeat(2048);
        observations.limactl = RouteTool::Present(hostile.clone());
        observations.orb = RouteTool::Unknown(hostile.clone());
        observations.ssh = RouteTool::Unknown(hostile.clone());
        observations.embedded_vm = Some(EmbeddedVmObservation {
            route_state: "policy_denied",
            native_arch: hostile.clone(),
            translation: "native",
            hv_support: "supported",
            install_root: "present_protected",
            helper_identity: "adhoc_only",
            production_policy: "absent_denied",
            source_parity: "unknown",
            detail: hostile,
        });
        let report = crate::doctor::evaluate(&macos_snapshot(&observations));
        // Checks exact keys, all 11 host IDs, WARN rows 6.., all 10 storage IDs,
        // failure aggregation, and the fixed 24-line text layout on every OS.
        assert_report_contract(&report);
        let json = serde_json::to_value(&report).unwrap();
        assert_no_control_characters(&json);
        assert!(json["storage"]["observations"].get("macos_route").is_some());
        assert!(report.checks[0].reason.contains("\\n"));
        assert!(report.checks[0].reason.len() < 32 * 1024);
        let mut text = Vec::new();
        crate::doctor::render(&report, false, &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.lines().count(), 24);
        for line in text.lines() {
            assert!(!line.chars().any(char::is_control));
        }
    }

    #[test]
    fn linux_snapshot_omits_macos_route_even_if_one_is_injected() {
        let mut snapshot = healthy_doctor_snapshot();
        assert!(snapshot.macos_route.is_none());
        for injected in [false, true] {
            if injected {
                snapshot.macos_route = Some(evaluate(&healthy_observations("aarch64")));
            }
            let report = crate::doctor::evaluate(&snapshot);
            assert_report_contract(&report);
            assert_eq!(report.checks[0].status, Status::Pass);
            assert_eq!(report.checks[0].reason, "Linux");
            assert!(report.storage.observations.macos_route.is_none());
            let json = serde_json::to_value(&report).unwrap();
            assert!(json["storage"]["observations"].get("macos_route").is_none());
        }
    }

    #[test]
    fn embedded_vm_observation_preserves_schema_v2_24_lines_and_native_fail() {
        let mut observations = healthy_observations("aarch64");
        observations.embedded_vm = Some(EmbeddedVmObservation {
            route_state: "offline_verified_unbooted",
            native_arch: "aarch64".to_owned(),
            translation: "native",
            hv_support: "supported",
            install_root: "present_protected",
            helper_identity: "production_pinned_valid",
            production_policy: "installed_valid",
            source_parity: "matched_clean",
            detail: "offline static verification passed; doctor never boots the VM".to_owned(),
        });
        let snapshot = macos_snapshot(&observations);
        let report = crate::doctor::evaluate(&snapshot);
        assert_report_contract(&report);
        assert!(report.has_failures);
        assert_eq!(report.checks[0].status, Status::Fail);
        let route = report.storage.observations.macos_route.as_ref().unwrap();
        assert_eq!(route.containment_status.status, Status::Fail);
        assert!(route
            .containment_status
            .reason
            .contains("MacOsHasNoReviewedProfile"));
        let json = serde_json::to_value(&report).unwrap();
        let vm = &json["storage"]["observations"]["macos_route"]["embedded_vm"];
        assert_eq!(vm["route_state"], "offline_verified_unbooted");
        assert_eq!(vm["hv_support"], "supported");
        assert_eq!(vm["helper_identity"], "production_pinned_valid");
        assert_eq!(vm["production_policy"], "installed_valid");
        assert!(crate::doctor::write_report(&snapshot, true, &mut Vec::new()).is_err());
        assert!(crate::doctor::write_report(&snapshot, false, &mut Vec::new()).is_err());
    }

    #[test]
    fn other_non_linux_snapshot_omits_macos_route() {
        let mut snapshot = healthy_doctor_snapshot();
        snapshot.linux = false;
        let report = crate::doctor::evaluate(&snapshot);
        assert_report_contract(&report);
        assert_eq!(report.checks[0].reason, "this platform is not Linux");
        let json = serde_json::to_value(&report).unwrap();
        assert!(json["storage"]["observations"].get("macos_route").is_none());
    }
}
