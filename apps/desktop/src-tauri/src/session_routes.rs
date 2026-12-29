//! Native custody of session routes. Discovery never executes a guest command.
#[cfg(any(windows, target_os = "macos", test))]
use crate::session_client::capture;
use crate::session_client::{failure, ssh_program, SessionError, SSH_ARGS};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
#[cfg(any(windows, target_os = "macos", test))]
use std::time::Duration;

#[cfg(any(windows, test))]
const WSL_LIST: &[&str] = &["--list", "--quiet"];
#[cfg(any(target_os = "macos", test))]
const LIMA_MAX_INSTANCES: usize = 64;
#[cfg(any(target_os = "macos", test))]
const FORBIDDEN_MACOS_MOUNT_PREFIXES: &[&str] = &["/Users", "/mnt/mac", "/Volumes"];
#[cfg(any(target_os = "macos", test))]
const FORBIDDEN_SHARED_FSTYPES: &[&str] = &[
    "virtiofs",
    "9p",
    "fuse.sshfs",
    "vboxsf",
    "cifs",
    "nfs",
    "nfs4",
];
#[cfg(target_os = "macos")]
const LIMA_ISOLATION_PROBE: &str = concat!(
    "import json,os,sys\n",
    "mid=open('/etc/machine-id','r',encoding='utf-8').read().strip()\n",
    "mounts=[]\n",
    "for line in open('/proc/mounts','r',encoding='utf-8'):\n",
    " p=line.split()\n",
    " if len(p)>=3: mounts.append({'mount_point':p[1],'fstype':p[2]})\n",
    "sys.stdout.write(json.dumps({'machine_id':mid,'ssh_auth_sock':os.environ.get('SSH_AUTH_SOCK'),'mounts':mounts}))\n"
);
const MAX_LIST: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    Ssh,
    Wsl,
    Lima,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Identity {
    Ssh,
    Wsl { distribution: String },
    Lima { instance: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Execution {
    pub(crate) identity: Identity,
    pub(crate) executable: PathBuf,
}
impl Execution {
    pub(crate) fn is_ssh(&self) -> bool {
        matches!(self.identity, Identity::Ssh)
    }
    pub(crate) fn route_kind(&self) -> RouteKind {
        match &self.identity {
            Identity::Ssh => RouteKind::Ssh,
            Identity::Wsl { .. } => RouteKind::Wsl,
            Identity::Lima { .. } => RouteKind::Lima,
        }
    }
    pub(crate) fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        match &self.identity {
            Identity::Ssh => {
                command.args(SSH_ARGS);
            }
            Identity::Wsl { distribution } => {
                crate::session_prepared::wsl_command(&mut command, distribution);
            }
            Identity::Lima { instance } => {
                crate::session_prepared::lima_command(&mut command, instance);
            }
        }
        command
    }
    pub(crate) fn setup_command(&self) -> Result<Command, SessionError> {
        if self.is_ssh() {
            return Err(failure(
                "setup_route_required",
                "Choose an installed local WSL distribution or Lima VM for setup.",
                false,
            ));
        }
        let mut command = self.command();
        command.arg("prepare");
        Ok(command)
    }
    pub(crate) fn verify_before_exec(&self) -> Result<Option<String>, SessionError> {
        #[cfg(target_os = "macos")]
        if let Identity::Lima { instance } = &self.identity {
            return verify_lima_guest_isolation(&self.executable, instance).map(Some);
        }
        Ok(None)
    }
    fn label(&self) -> String {
        match &self.identity {
            Identity::Ssh => "Remote SSH · mars-workbench".into(),
            Identity::Wsl { distribution } => format!("Local WSL · {distribution}"),
            Identity::Lima { instance } => format!("Local Lima · {instance}"),
        }
    }
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionBinding {
    pub route: Identity,
    pub service_id: String,
}
impl SessionBinding {
    pub(crate) fn valid(&self) -> bool {
        crate::session_client::service_id(&self.service_id)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteHandle {
    pub handle: String,
}
#[derive(Serialize)]
pub struct RouteChoice {
    pub route: RouteHandle,
    pub label: String,
    pub route_kind: RouteKind,
    pub setup_available: bool,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Available,
    Unavailable,
    NotConfigured,
}
#[derive(Serialize)]
pub struct RouteDiscovery {
    pub routes: Vec<RouteChoice>,
    pub selected: Option<RouteHandle>,
    pub local: Availability,
    pub remote: Availability,
}
struct Snapshot {
    executions: Vec<Execution>,
    local: Availability,
    remote: Availability,
}
trait Discovery: Send + Sync {
    fn snapshot(&self) -> Snapshot;
}
struct SystemDiscovery;
impl Discovery for SystemDiscovery {
    fn snapshot(&self) -> Snapshot {
        let mut executions = Vec::new();
        let remote = match ssh_program() {
            Ok(executable) if executable.is_file() => {
                executions.push(Execution {
                    identity: Identity::Ssh,
                    executable,
                });
                Availability::Available
            }
            _ => Availability::Unavailable,
        };
        let local = match registered_local_guests() {
            Ok(guests) => {
                let availability = if guests.is_empty() {
                    Availability::NotConfigured
                } else {
                    Availability::Available
                };
                executions.extend(guests);
                availability
            }
            Err(_) => Availability::Unavailable,
        };
        Snapshot {
            executions,
            local,
            remote,
        }
    }
}

#[cfg(windows)]
fn registered_local_guests() -> Result<Vec<Execution>, SessionError> {
    // Reuse the existing account transport's Win32 system-directory resolver.
    // Never consult PATH, renderer paths, registry guesses, or the online catalog.
    let path = crate::authority_client::system_wsl_path().map_err(|_| unavailable())?;
    if !path.is_file() {
        return Err(unavailable());
    }
    let output = capture(list_command(&path), Vec::new(), Duration::from_secs(5))?;
    let names = parse_listing(output)?;
    Ok(names
        .into_iter()
        .map(|distribution| Execution {
            identity: Identity::Wsl { distribution },
            executable: path.clone(),
        })
        .collect())
}
#[cfg(target_os = "macos")]
fn trusted_limactl_path() -> Result<PathBuf, SessionError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let euid = unsafe { libc::geteuid() };
    for candidate in ["/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"] {
        let Ok(canonical) = std::fs::canonicalize(candidate) else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(&canonical) else {
            continue;
        };
        let mode = meta.permissions().mode();
        if meta.is_file()
            && (meta.uid() == 0 || meta.uid() == euid)
            && (mode & 0o111 != 0)
            && (mode & 0o022 == 0)
        {
            return Ok(canonical);
        }
    }
    Err(unavailable())
}
#[cfg(target_os = "macos")]
fn registered_local_guests() -> Result<Vec<Execution>, SessionError> {
    let path = trusted_limactl_path()?;
    let mut command = Command::new(&path);
    command.args(["list", "--json"]);
    let output = capture(command, Vec::new(), Duration::from_secs(5))?;
    if output.exit != Some(0) {
        return Err(unavailable());
    }
    let instances = parse_lima_instances(&output.stdout)?;
    let mut guests = Vec::new();
    for instance in instances {
        if read_vm_record(&instance).is_ok() {
            guests.push(Execution {
                identity: Identity::Lima { instance },
                executable: path.clone(),
            });
        }
    }
    Ok(guests)
}
#[cfg(not(any(windows, target_os = "macos")))]
fn registered_local_guests() -> Result<Vec<Execution>, SessionError> {
    Err(unavailable())
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn valid_lima_instance(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn valid_machine_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value != "00000000000000000000000000000000"
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_lima_instances(bytes: &[u8]) -> Result<Vec<String>, SessionError> {
    if bytes.len() > MAX_LIST {
        return Err(unavailable());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| unavailable())?;
    let mut seen = HashSet::new();
    let mut running = Vec::new();
    let mut total = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total += 1;
        if total > LIMA_MAX_INSTANCES {
            return Err(unavailable());
        }
        let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| unavailable())?;
        let obj = value.as_object().ok_or_else(unavailable)?;
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(unavailable)?;
        if !valid_lima_instance(name) || !seen.insert(name.to_owned()) {
            return Err(unavailable());
        }
        let status = obj.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if status != "Running" {
            continue;
        }
        let Some(config) = obj.get("config").and_then(|v| v.as_object()) else {
            continue;
        };
        let mounts_empty = match config.get("mounts") {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::Array(arr)) => arr.is_empty(),
            _ => false,
        };
        let forward_agent_disabled = config
            .get("ssh")
            .and_then(|v| v.as_object())
            .and_then(|s| s.get("forwardAgent"))
            .and_then(|v| v.as_bool())
            == Some(false);
        if mounts_empty && forward_agent_disabled {
            running.push(name.to_owned());
        }
    }
    running.sort_by_key(|name| match name.as_str() {
        "mars-runtime" => 0u8,
        "mars-linux" => 1u8,
        _ => 2u8,
    });
    Ok(running)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_vm_record(text: &str, expected_instance: &str) -> Result<String, SessionError> {
    let mut created_by: Option<&str> = None;
    let mut created_at: Option<&str> = None;
    let mut provider: Option<&str> = None;
    let mut name: Option<&str> = None;
    let mut machine_id: Option<&str> = None;
    for line in text.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let val = val.trim();
        let slot = match key.trim() {
            "created_by" => &mut created_by,
            "created_at" => &mut created_at,
            "provider" => &mut provider,
            "name" => &mut name,
            "machine_id" => &mut machine_id,
            _ => continue,
        };
        if slot.replace(val).is_some() {
            return Err(unavailable());
        }
    }
    if created_by != Some("mars-macos-setup")
        || provider != Some("lima")
        || name != Some(expected_instance)
    {
        return Err(unavailable());
    }
    let mid = machine_id.ok_or_else(unavailable)?;
    if !valid_machine_id(mid) {
        return Err(unavailable());
    }
    Ok(mid.to_owned())
}

/// Optional `network_profile` in the setup-owned VM record. Lima's built-in
/// user-mode network (which `host.lima.internal` relies on) is egress; an
/// explicit `none` or any unknown value keeps the host broker refused.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_vm_network_profile(text: &str) -> Result<String, SessionError> {
    let mut profile: Option<&str> = None;
    for line in text.lines() {
        if let Some(("network_profile", value)) = line
            .split_once('=')
            .map(|(key, value)| (key.trim(), value.trim()))
        {
            if profile.replace(value).is_some() {
                return Err(unavailable());
            }
        }
    }
    Ok(profile.unwrap_or("egress").to_owned())
}

#[cfg(target_os = "macos")]
pub(crate) fn lima_network_profile(instance: &str) -> Result<String, SessionError> {
    let text = read_vm_record_text(instance)?;
    parse_vm_record(&text, instance)?;
    parse_vm_network_profile(&text)
}

#[cfg(target_os = "macos")]
fn read_vm_record(instance: &str) -> Result<String, SessionError> {
    parse_vm_record(&read_vm_record_text(instance)?, instance)
}

#[cfg(target_os = "macos")]
fn read_vm_record_text(instance: &str) -> Result<String, SessionError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if !valid_lima_instance(instance) {
        return Err(unavailable());
    }
    let home = std::env::var_os("HOME").ok_or_else(unavailable)?;
    let path = PathBuf::from(home).join(format!("{instance}.vm-record"));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|_| unavailable())?;
    let meta = file.metadata().map_err(|_| unavailable())?;
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != euid
        || (meta.permissions().mode() & 0o022 != 0)
        || meta.len() > MAX_LIST as u64
    {
        return Err(unavailable());
    }
    let bytes = crate::session_client::read_capped(file, MAX_LIST).map_err(|_| unavailable())?;
    String::from_utf8(bytes).map_err(|_| unavailable())
}

#[cfg(any(target_os = "macos", test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestMount {
    mount_point: String,
    fstype: String,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimaIsolationSnapshot {
    machine_id: String,
    ssh_auth_sock: Option<String>,
    mounts: Vec<GuestMount>,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn validate_lima_guest_isolation(
    bytes: &[u8],
    expected_machine_id: &str,
) -> Result<(), SessionError> {
    if bytes.len() > MAX_LIST {
        return Err(unavailable());
    }
    let snap: LimaIsolationSnapshot = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
    if !valid_machine_id(&snap.machine_id) || snap.machine_id != expected_machine_id {
        return Err(failure(
            "lima_isolation_failed",
            "The Lima VM machine identity does not match its verified ownership record.",
            false,
        ));
    }
    if snap.ssh_auth_sock.as_deref().is_some_and(|v| !v.is_empty()) {
        return Err(failure(
            "lima_isolation_failed",
            "The Lima VM has SSH agent forwarding active, which violates mount-free isolation.",
            false,
        ));
    }
    for mount in &snap.mounts {
        if FORBIDDEN_SHARED_FSTYPES.contains(&mount.fstype.as_str()) {
            return Err(failure(
                "lima_isolation_failed",
                "The Lima VM has a forbidden shared filesystem mounted.",
                false,
            ));
        }
        if FORBIDDEN_MACOS_MOUNT_PREFIXES.iter().any(|prefix| {
            mount.mount_point == *prefix
                || mount
                    .mount_point
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return Err(failure(
                "lima_isolation_failed",
                "The Lima VM has a forbidden macOS host path mounted.",
                false,
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_lima_guest_isolation(
    executable: &std::path::Path,
    instance: &str,
) -> Result<String, SessionError> {
    let expected_machine_id = read_vm_record(instance)?;
    let mut command = Command::new(executable);
    command.args([
        "shell",
        "--workdir",
        "/",
        instance,
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        LIMA_ISOLATION_PROBE,
    ]);
    let output = capture(command, Vec::new(), Duration::from_secs(10))?;
    if output.exit != Some(0) {
        return Err(failure(
            "lima_isolation_failed",
            "Could not verify Lima VM ownership and isolation.",
            false,
        ));
    }
    validate_lima_guest_isolation(&output.stdout, &expected_machine_id)?;
    Ok(expected_machine_id)
}
fn unavailable() -> SessionError {
    failure(
        "route_unavailable",
        "This session route is unavailable. Check the existing operator setup.",
        false,
    )
}
#[cfg(any(windows, test))]
fn list_command(path: &std::path::Path) -> Command {
    let mut command = Command::new(path);
    command.args(WSL_LIST);
    command
}
#[cfg(any(windows, test))]
fn parse_listing(output: crate::session_client::Captured) -> Result<Vec<String>, SessionError> {
    if output.exit != Some(0) {
        return Err(unavailable());
    }
    parse_distributions(&output.stdout)
}
fn valid_distribution(name: &str) -> bool {
    !name.is_empty()
        && name.encode_utf16().count() <= 256
        && !name.starts_with('-')
        && name.trim() == name
        && name
            .chars()
            .all(|c| !c.is_control() && !"\\/:*?\"<>|".contains(c))
}
pub(crate) fn parse_distributions(bytes: &[u8]) -> Result<Vec<String>, SessionError> {
    if bytes.len() > MAX_LIST {
        return Err(unavailable());
    }
    // wsl.exe normally emits UTF-16LE to a pipe, including on localized Windows.
    // Accept strict UTF-8 too; never strip NULs or decode lossy/truncated output.
    let big_endian = bytes.starts_with(&[0xfe, 0xff]);
    let text = if big_endian || bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
        let bytes = bytes
            .strip_prefix(&[0xff, 0xfe])
            .or_else(|| bytes.strip_prefix(&[0xfe, 0xff]))
            .unwrap_or(bytes);
        if !bytes.len().is_multiple_of(2) {
            return Err(unavailable());
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|b| {
                if big_endian {
                    u16::from_be_bytes([b[0], b[1]])
                } else {
                    u16::from_le_bytes([b[0], b[1]])
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|_| unavailable())?
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| unavailable())?
            .trim_start_matches('\u{feff}')
            .to_owned()
    };
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if !valid_distribution(line) || !seen.insert(line.to_owned()) || names.len() >= 256 {
            return Err(unavailable());
        }
        names.push(line.to_owned());
    }
    Ok(names)
}

struct Registry {
    entries: Vec<(RouteHandle, Execution)>,
    remembered: Option<Identity>,
    preference_loaded: bool,
    sequence: u64,
    nonce: RandomState,
}
#[derive(Clone)]
pub struct SessionState {
    registry: Arc<Mutex<Registry>>,
    discovery: Arc<dyn Discovery>,
    preference: Option<PathBuf>,
    /// Desktop-owned host relays for brokered Lima runs (one per run).
    pub(crate) vm_relays: crate::vm_cam::VmRelayRegistry,
}
impl Default for SessionState {
    fn default() -> Self {
        let preference =
            crate::paths::project_dirs().map(|dirs| dirs.data_dir().join("sessions-route.json"));
        Self::new(Arc::new(SystemDiscovery), preference)
    }
}
impl SessionState {
    #[cfg(test)]
    pub(crate) fn for_test(executions: Vec<Execution>) -> Self {
        struct StaticDiscovery(Vec<Execution>);
        impl Discovery for StaticDiscovery {
            fn snapshot(&self) -> Snapshot {
                Snapshot {
                    executions: self.0.clone(),
                    local: Availability::Available,
                    remote: Availability::Unavailable,
                }
            }
        }
        Self::new(Arc::new(StaticDiscovery(executions)), None)
    }
    fn new(discovery: Arc<dyn Discovery>, preference: Option<PathBuf>) -> Self {
        Self {
            registry: Arc::new(Mutex::new(Registry {
                entries: Vec::new(),
                remembered: None,
                preference_loaded: false,
                sequence: 0,
                nonce: RandomState::new(),
            })),
            discovery,
            preference,
            vm_relays: crate::vm_cam::VmRelayRegistry::default(),
        }
    }
}
fn stale() -> SessionError {
    failure("stale_route", "Choose an available session route and connect again. The previous route is unavailable or expired.", false)
}
impl SessionState {
    pub fn discover(&self) -> Result<RouteDiscovery, SessionError> {
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        if !registry.preference_loaded {
            registry.remembered = self.preference.as_ref().and_then(|path| {
                let metadata = std::fs::symlink_metadata(path).ok()?;
                if !metadata.is_file() || metadata.len() > 4096 {
                    return None;
                }
                let file = std::fs::File::open(path).ok()?;
                let bytes = crate::session_client::read_capped(file, 4096).ok()?;
                serde_json::from_slice(&bytes).ok()
            });
            registry.preference_loaded = true;
        }
        let snapshot = self.discovery.snapshot();
        let previous = std::mem::take(&mut registry.entries);
        let mut routes = Vec::new();
        let mut selected = None;
        for execution in snapshot.executions {
            // Preserve handles for unchanged choices across overlapping discovery
            // effects; a removed/replaced execution never retains its old handle.
            let route = if let Some((route, _)) = previous.iter().find(|(_, e)| e == &execution) {
                route.clone()
            } else {
                registry.sequence += 1;
                let mut hash = registry.nonce.build_hasher();
                hash.write_u64(registry.sequence);
                RouteHandle {
                    handle: format!("session-{:016x}", hash.finish()),
                }
            };
            if registry.remembered.as_ref() == Some(&execution.identity) {
                selected = Some(route.clone());
            }
            routes.push(RouteChoice {
                route: route.clone(),
                label: execution.label(),
                route_kind: execution.route_kind(),
                setup_available: !execution.is_ssh(),
            });
            registry.entries.push((route, execution));
        }
        if selected.is_none() {
            registry.remembered = None;
        }
        Ok(RouteDiscovery {
            routes,
            selected,
            local: snapshot.local,
            remote: snapshot.remote,
        })
    }
    pub(crate) fn resolve(&self, route: Option<&RouteHandle>) -> Result<Execution, SessionError> {
        let registry = self.registry.lock().map_err(|_| unavailable())?;
        let route = route.ok_or_else(stale)?;
        let execution = registry
            .entries
            .iter()
            .find(|(r, _)| r.handle == route.handle)
            .map(|(_, e)| e)
            .ok_or_else(stale)?;
        // Re-list before execution. Removed distributions and changed system paths
        // cannot fall back to the default guest or another executable.
        if !self.discovery.snapshot().executions.contains(execution) {
            return Err(stale());
        }
        Ok(execution.clone())
    }
    pub(crate) fn remember(&self, route: &RouteHandle) -> Result<(), SessionError> {
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        let identity = registry
            .entries
            .iter()
            .find(|(r, _)| r.handle == route.handle)
            .map(|(_, e)| e.identity.clone())
            .ok_or_else(|| failure("route_storage", "The route changed during the completed exchange. Preserve the original request and reconnect to the same installation.", true))?;
        if let Some(path) = &self.preference {
            let save = || -> Result<(), crate::error::Error> {
                crate::fsx::create_dir_all_private(path.parent().expect("preference parent"))?;
                let bytes = serde_json::to_vec(&identity).expect("serializable route identity");
                crate::fsx::write_atomic(path, &bytes)
            };
            save().map_err(|_| failure("route_storage", "The exchange completed but its route could not be remembered. Preserve the original request and restore app storage.", true))?;
        }
        registry.remembered = Some(identity);
        Ok(())
    }
}
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_routes(
    state: tauri::State<'_, SessionState>,
) -> Result<RouteDiscovery, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.discover())
        .await
        .map_err(|_| unavailable())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn inbox_scan_binds_and_revision_checks_original_domain_before_dispatch() {
        use crate::session_client::{exchange, SessionRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("fixture-client");
        let marker = temp.path().join("requests");
        let dispatches = temp.path().join("dispatches");
        let identity = temp.path().join("identity");
        let service = format!("s-{}", "a".repeat(64));
        std::fs::write(&identity, &service).unwrap();
        // Only this bounded local fixture is executable. No SSH, GitHub or
        // provider process runs. The service identity gate precedes dispatch.
        std::fs::write(&executable, format!(r#"#!/usr/bin/python3
import json,sys
r=json.load(sys.stdin)
with open({marker:?}, 'a') as f: f.write(json.dumps(r)+'\n')
with open({identity:?}) as f: service=f.read()
body={{'version':1,'ok':True,'service_id':service,'capabilities':{{}}}}
if r.get('expected_service_id',service)!=service:
    body.update(ok=False,error={{'code':'service_mismatch','message':'fixture mismatch'}})
    print(json.dumps(body))
    sys.exit(1)
if r['command']=='inbox_scan':
    body['result']={{'project_path':r['project_path'],'repository':'example/project','items':[]}}
else:
    assert r['command']=='inbox_revision'
    assert r['request_id']==r['observation_id']== 'ci-'+'1'*64
    with open({dispatches:?}, 'a') as f: f.write(r['request_id']+'\n')
    body['result']={{'project_path':r['project_path'],'observation_id':r['observation_id'],'state':'submitted_unconfirmed',
        'run':{{'run_id':'wb-'+'2'*32,'kind':'task','attempt':1,'state':'running','terminal':False,'mars':{{'available':False}}}}}}
print(json.dumps(body))
"#, marker = marker, identity = identity, dispatches = dispatches)).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = SessionState::new(
            Arc::new(FakeDiscovery(Mutex::new(vec![
                Execution {
                    identity: Identity::Ssh,
                    executable: executable.clone(),
                },
                Execution {
                    identity: Identity::Wsl {
                        distribution: "Foreign Guest".into(),
                    },
                    executable,
                },
            ]))),
            None,
        );
        let routes = state.discover().unwrap();
        let route = Some(routes.routes[0].route.clone());
        let scan = exchange(
            SessionRequest::InboxScan {
                project_path: "/repo".into(),
            },
            route.clone(),
            None,
            &state,
        )
        .unwrap();
        let binding = scan.binding.unwrap();
        assert_eq!(binding.service_id, service);
        let request = || SessionRequest::InboxRevision {
            project_path: "/repo".into(),
            observation_id: format!("ci-{}", "1".repeat(64)),
            request_id: format!("ci-{}", "1".repeat(64)),
        };
        let before = std::fs::read(&marker).unwrap();
        assert_eq!(
            exchange(request(), route.clone(), None, &state)
                .unwrap_err()
                .code,
            "unbound_request"
        );
        assert_eq!(
            exchange(
                request(),
                Some(routes.routes[1].route.clone()),
                Some(binding.clone()),
                &state
            )
            .unwrap_err()
            .code,
            "route_mismatch"
        );
        let mut invalid = binding.clone();
        invalid.service_id = "unsafe".into();
        assert_eq!(
            exchange(request(), route.clone(), Some(invalid), &state)
                .unwrap_err()
                .code,
            "route_mismatch"
        );
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            before,
            "identity refusals must not spawn a client"
        );
        let result = exchange(request(), route.clone(), Some(binding.clone()), &state).unwrap();
        assert_eq!(result.binding, Some(binding.clone()));
        assert_eq!(
            result.inbox_revision.unwrap().state,
            "submitted_unconfirmed"
        );
        let dispatched = std::fs::read(&dispatches).unwrap();
        std::fs::write(&identity, format!("s-{}", "b".repeat(64))).unwrap();
        let error = exchange(request(), route, Some(binding), &state).unwrap_err();
        assert_eq!(error.code, "service_mismatch");
        assert!(!error.ambiguous);
        assert_eq!(
            std::fs::read(dispatches).unwrap(),
            dispatched,
            "a changed service must not dispatch the revision"
        );
        let requests = std::fs::read_to_string(marker).unwrap();
        let requests: Vec<serde_json::Value> = requests
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(requests[0].get("expected_service_id").is_none());
        assert_eq!(requests[1]["expected_service_id"], service);
        assert_eq!(
            requests[1], requests[2],
            "reconciliation preserves every original request field"
        );
    }

    #[cfg(unix)]
    #[test]
    fn actual_exchange_checks_original_route_and_keeps_service_result_on_preference_refusal() {
        use crate::session_client::{exchange, SessionRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("client");
        let marker = temp.path().join("requests");
        let id = "wb-0123456789abcdef0123456789abcdef";
        let service = format!("s-{}", "a".repeat(64));
        let body = serde_json::json!({"version":1,"ok":true,"service_id":service,"capabilities":{},
            "result":{"run_id":id,"kind":"task","attempt":1,"state":"running","terminal":false,
                "mars":{"available":false}, "persistence":{"saved":false,"stage":"enrichment","error":"disk_full","execution_saved":true}}});
        std::fs::write(&executable, format!("#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\nopen({:?},'a').write(json.dumps(r)+'\\n')\nbody=json.loads({:?})\nif r['command']=='list': body['result']={{'runs':[],'next_after':None}}\nelse: assert r['expected_service_id']==body['service_id']\nprint(json.dumps(body))\n", marker.to_str().unwrap(), body.to_string())).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let discovery = Arc::new(FakeDiscovery(Mutex::new(vec![
            Execution {
                identity: Identity::Ssh,
                executable: executable.clone(),
            },
            Execution {
                identity: Identity::Wsl {
                    distribution: "Different Guest".into(),
                },
                executable,
            },
        ])));
        // A regular file used as a parent reliably refuses preference writes.
        let blocker = temp.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let state = SessionState::new(discovery, Some(blocker.join("preference")));
        let routes = state.discover().unwrap();
        let route = Some(routes.routes[0].route.clone());
        let list = exchange(
            SessionRequest::List {
                after: None,
                limit: Some(1),
            },
            route.clone(),
            None,
            &state,
        )
        .unwrap();
        let binding = list.binding.unwrap();
        let brokered_binding = binding.clone();
        let request = || SessionRequest::Start {
            request_id: "uncertain".into(),
            host_broker: None,
            task: Some("exact goal".into()),
            scope: None,
            issue: None,
        };
        let result = exchange(request(), route.clone(), Some(binding.clone()), &state).unwrap();
        assert!(!result.route_preference_saved);
        assert_eq!(result.runs[0].run_id, id);
        assert!(result.runs[0].persistence.is_some());
        let before = std::fs::read(&marker).unwrap();
        assert_eq!(
            exchange(
                request(),
                Some(routes.routes[1].route.clone()),
                Some(binding),
                &state
            )
            .unwrap_err()
            .code,
            "route_mismatch"
        );
        assert_eq!(
            exchange(request(), route.clone(), None, &state)
                .unwrap_err()
                .code,
            "unbound_request"
        );
        // A host-brokered Start is refused on a non-Lima route before any
        // account access, relay or guest process; it never falls back.
        let brokered = SessionRequest::Start {
            request_id: "brokered".into(),
            host_broker: Some(crate::vm_cam::HostBrokerSelection {
                provider_id: "claude-code".into(),
                binding_sha256: "a".repeat(64),
            }),
            task: Some("exact goal".into()),
            scope: None,
            issue: None,
        };
        assert_eq!(
            exchange(brokered, route, Some(brokered_binding), &state)
                .unwrap_err()
                .code,
            "host_broker_route"
        );
        assert!(state.vm_relays.is_empty_for_test());
        assert_eq!(
            std::fs::read(marker).unwrap(),
            before,
            "no client spawned for an unbound, brokered or different route replay"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_route_previews_confirms_and_lists_real_prepared_service_without_accounts() {
        use crate::session_client::{exchange, SessionRequest};
        use crate::session_prepared::{exchange as setup, SetupRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("project with spaces");
        let home = temp.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let mars = bin.join("mars");
        std::fs::write(&mars, b"#!/bin/sh\nexit 91\n").unwrap();
        std::fs::set_permissions(&mars, std::fs::Permissions::from_mode(0o700)).unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/Example/Project.git",
            ],
        ] {
            let mut git = Command::new("/usr/bin/git");
            if repo.exists() {
                git.arg("-C").arg(&repo);
            }
            git.args(args);
            if !repo.exists() {
                git.arg(&repo);
            }
            assert!(git.status().unwrap().success());
        }
        let executable = temp.path().join("wsl-fixture");
        std::fs::write(
            &executable,
            include_str!("../../../../scripts/tests/fixtures/prepared_route.py"),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let discovery = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Fixture Linux".into(),
            },
            executable,
        }])));
        let state = SessionState::new(discovery.clone(), Some(temp.path().join("route.json")));
        let choices = state.discover().unwrap();
        let route = choices.routes[0].route.clone();
        let policy = temp.path().join("validation.json");
        std::fs::write(&policy, br#"{"version":1,"commands":["false"]}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut request = SetupRequest {
            repo: repo.to_str().unwrap().into(),
            github_repo: "Example/Project".into(),
            confirm: None,
            mars: Some(mars.to_str().unwrap().into()),
            validation_policy: Some(policy.to_str().unwrap().into()),
            apply_branch: Some("workbench/integration".into()),
            inbox_project_root: Some(r"C:\Projects\Project".into()),
        };
        let preview = setup(request.clone(), route.clone(), &state).unwrap();
        assert_eq!(preview.mars, request.mars.clone().unwrap());
        assert_eq!(preview.validation_policy, request.validation_policy);
        assert_eq!(preview.apply_branch, request.apply_branch);
        assert_eq!(preview.inbox_project_root, request.inbox_project_root);
        let prepared_root = home.join(".local/share/mars/workbench");
        assert!(!prepared_root.exists(), "preview must not install");
        assert!(
            !temp.path().join("route.json").exists(),
            "setup cannot change the active preference"
        );
        request.confirm = Some(preview.preview_id.clone());
        let confirmed = setup(request.clone(), route.clone(), &state).unwrap();
        assert!(confirmed.writes);
        let binding = confirmed.binding.unwrap();
        let repeated = setup(request.clone(), route.clone(), &state).unwrap();
        assert!(!repeated.writes);
        assert_eq!(repeated.binding.as_ref(), Some(&binding));
        let nonce = std::fs::read(prepared_root.join("state/service-identity.json")).unwrap();
        let list = exchange(
            SessionRequest::List {
                after: None,
                limit: Some(100),
            },
            Some(route.clone()),
            Some(binding.clone()),
            &state,
        )
        .unwrap();
        assert!(list.runs.is_empty());
        assert_eq!(list.binding, Some(binding));
        assert!(list.capabilities.start);
        assert_eq!(
            nonce,
            std::fs::read(prepared_root.join("state/service-identity.json")).unwrap()
        );
        request.confirm = None;
        request.github_repo = "Other/Project".into();
        assert_eq!(
            setup(request.clone(), route.clone(), &state)
                .unwrap_err()
                .code,
            "repository_mismatch"
        );
        let before = std::fs::read(temp.path().join("transport-calls")).unwrap();
        discovery.0.lock().unwrap().clear();
        assert_eq!(
            setup(request, route, &state).unwrap_err().code,
            "stale_route"
        );
        assert_eq!(
            before,
            std::fs::read(temp.path().join("transport-calls")).unwrap()
        );
    }

    #[test]
    fn quiet_list_encoding_is_strict_and_preserves_exact_names() {
        let text = "Guest-Test\r\n研究 Linux (Test); $literal\r\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for bytes in [
            text.as_bytes().to_vec(),
            utf16.clone(),
            [vec![255, 254], utf16].concat(),
            [
                vec![254, 255],
                text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            ]
            .concat(),
        ] {
            assert_eq!(
                parse_distributions(&bytes).unwrap(),
                ["Guest-Test", "研究 Linux (Test); $literal"]
            );
        }
        assert!(parse_distributions(b"").unwrap().is_empty());
        for exit in [None, Some(1), Some(255)] {
            assert!(parse_listing(crate::session_client::Captured {
                stdout: b"Localized diagnostic".to_vec(),
                exit
            })
            .is_err());
        }
        for bytes in [
            b"--exec\n".to_vec(),
            b"Guest/other".to_vec(),
            b"Guest\nGuest".to_vec(),
            b"* Guest (Default)".to_vec(),
            vec![255, 254, 0],
            vec![0, 216],
            vec![0; MAX_LIST + 1],
            b" Guest".to_vec(),
            b"Guest\0other".to_vec(),
        ] {
            assert!(parse_distributions(&bytes).is_err(), "{bytes:?}");
        }
    }
    #[test]
    fn exact_list_and_exec_argv_have_no_shell_or_renderer_commands() {
        let execution = Execution {
            identity: Identity::Wsl {
                distribution: "研究 Linux (Test); $literal".into(),
            },
            executable: PathBuf::from("/fixture/system/wsl.exe"),
        };
        let command = execution.command();
        assert_eq!(command.get_program(), "/fixture/system/wsl.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--distribution",
                "研究 Linux (Test); $literal",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                include_str!("../../../../scripts/workbench/workbench-wsl.py")
            ]
        );
        assert_eq!(
            list_command(&execution.executable)
                .get_args()
                .collect::<Vec<_>>(),
            WSL_LIST
        );
        assert!(
            serde_json::from_str::<RouteHandle>(r#"{"handle":"x","executable":"other"}"#).is_err()
        );
        assert!(serde_json::from_str::<Identity>(r#"{"kind":"exec","command":"other"}"#).is_err());
    }
    struct FakeDiscovery(Mutex<Vec<Execution>>);
    impl Discovery for FakeDiscovery {
        fn snapshot(&self) -> Snapshot {
            Snapshot {
                executions: self.0.lock().unwrap().clone(),
                local: Availability::NotConfigured,
                remote: Availability::Unavailable,
            }
        }
    }
    #[test]
    fn handles_reject_unknown_stale_removed_and_changed_paths_and_restore_only_resolved_choice() {
        let fake = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        }])));
        let state = SessionState::new(fake.clone(), None);
        assert!(state.resolve(None).is_err());
        assert!(state
            .resolve(Some(&RouteHandle {
                handle: "--exec other".into()
            }))
            .is_err());
        let first = state.discover().unwrap();
        assert!(first.selected.is_none());
        let route = &first.routes[0].route;
        assert!(state.resolve(Some(route)).is_ok());
        state.remember(route).unwrap();
        let second = state.discover().unwrap();
        assert!(second.selected.is_some());
        assert!(state.resolve(Some(route)).is_ok());
        let current = &second.routes[0].route;
        fake.0.lock().unwrap()[0].executable = PathBuf::from("/fixture/changed.exe");
        assert!(state.resolve(Some(current)).is_err());
        fake.0.lock().unwrap().clear();
        assert!(state.resolve(Some(current)).is_err());
        let empty = state.discover().unwrap();
        assert!(empty.routes.is_empty());
        assert!(empty.selected.is_none());
        assert_eq!(empty.local, Availability::NotConfigured);
        assert_eq!(empty.remote, Availability::Unavailable);
        assert!(state.resolve(Some(current)).is_err());
        fake.0.lock().unwrap().push(Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        });
        let replacement = state.discover().unwrap();
        assert_ne!(replacement.routes[0].route.handle, current.handle);
        assert!(state.resolve(Some(current)).is_err());
    }
    #[test]
    fn native_preference_reopens_only_when_it_resolves_and_never_restores_old_handles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("selection.json");
        let fake = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        }])));
        let state = SessionState::new(fake.clone(), Some(path.clone()));
        let first = state.discover().unwrap();
        let old = first.routes[0].route.clone();
        state.remember(&old).unwrap();
        let reopened = SessionState::new(fake.clone(), Some(path.clone()));
        assert!(reopened.resolve(Some(&old)).is_err());
        assert!(reopened.discover().unwrap().selected.is_some());
        fake.0.lock().unwrap().clear();
        assert!(SessionState::new(fake.clone(), Some(path.clone()))
            .discover()
            .unwrap()
            .selected
            .is_none());
        std::fs::write(&path, br#"{"kind":"exec","executable":"other"}"#).unwrap();
        fake.0.lock().unwrap().push(Execution {
            identity: Identity::Ssh,
            executable: PathBuf::from("/fixture/ssh"),
        });
        assert!(SessionState::new(fake, Some(path))
            .discover()
            .unwrap()
            .selected
            .is_none());
    }
    #[cfg(unix)]
    #[test]
    fn unavailable_and_malformed_discovery_are_bounded_without_guest_execution() {
        assert!(capture(
            Command::new("/nonexistent/session-fixture"),
            vec![],
            Duration::from_millis(100)
        )
        .is_err());
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-I", "-c", "import time; time.sleep(10)"]);
        assert_eq!(
            capture(command, vec![], Duration::from_millis(100))
                .unwrap_err()
                .code,
            "timeout"
        );
    }

    #[test]
    fn parse_lima_instances_enforces_ndjson_isolation_and_bounds() {
        let valid = concat!(
            r#"{"name":"mars-linux","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            "\n",
            r#"{"name":"stopped-vm","status":"Stopped","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            "\n",
            r#"{"name":"mounted-vm","status":"Running","config":{"mounts":[{"location":"~"}],"ssh":{"forwardAgent":false}}}"#,
            "\n",
            r#"{"name":"agent-vm","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":true}}}"#,
            "\n"
        );
        assert_eq!(
            parse_lima_instances(valid.as_bytes()).unwrap(),
            vec!["mars-linux".to_string()]
        );
        let both = [
            r#"{"name":"other-vm","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            r#"{"name":"mars-linux","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            r#"{"name":"mars-runtime","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
        ]
        .join("\n");
        assert_eq!(
            parse_lima_instances(both.as_bytes()).unwrap(),
            vec![
                "mars-runtime".to_string(),
                "mars-linux".to_string(),
                "other-vm".to_string(),
            ]
        );
        // Duplicate names must be rejected even if one is stopped.
        let dup = concat!(
            r#"{"name":"mars-linux","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            "\n",
            r#"{"name":"mars-linux","status":"Stopped","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#,
            "\n"
        );
        assert!(parse_lima_instances(dup.as_bytes()).is_err());
        // Malformed JSON and invalid names are rejected.
        assert!(parse_lima_instances(b"{not-json\n").is_err());
        assert!(parse_lima_instances(
            br#"{"name":"-bad","status":"Running","config":{"mounts":[],"ssh":{"forwardAgent":false}}}"#
        )
        .is_err());
        // Oversized input is rejected.
        let oversized = vec![b' '; MAX_LIST + 1];
        assert!(parse_lima_instances(&oversized).is_err());
    }

    #[test]
    fn parse_vm_record_rejects_duplicates_wrong_fields_and_zero_machine_id() {
        let mid = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let good = format!(
            "created_by=mars-macos-setup\ncreated_at=2026-12-18T02:36:04Z\nprovider=lima\nname=mars-linux\nmachine_id={mid}\nNAME STATUS\n"
        );
        assert_eq!(parse_vm_record(&good, "mars-linux").unwrap(), mid);
        // Duplicate field rejected.
        let dup = format!(
            "created_by=mars-macos-setup\ncreated_by=mars-macos-setup\nprovider=lima\nname=mars-linux\nmachine_id={mid}\n"
        );
        assert!(parse_vm_record(&dup, "mars-linux").is_err());
        // Duplicate created_at rejected.
        let dup_created_at = format!(
            "created_by=mars-macos-setup\ncreated_at=2026-12-18T02:36:04Z\ncreated_at=2026-12-18T02:36:05Z\nprovider=lima\nname=mars-linux\nmachine_id={mid}\n"
        );
        assert!(parse_vm_record(&dup_created_at, "mars-linux").is_err());
        // Duplicate ownership field after a non-'=' separator line rejected.
        let dup_after_sep = format!(
            "created_by=mars-macos-setup\nprovider=lima\nname=mars-linux\nmachine_id={mid}\nNAME STATUS\nmachine_id={mid}\n"
        );
        assert!(parse_vm_record(&dup_after_sep, "mars-linux").is_err());
        // All-zero machine_id rejected.
        let zero = "created_by=mars-macos-setup\nprovider=lima\nname=mars-linux\nmachine_id=00000000000000000000000000000000\n";
        assert!(parse_vm_record(zero, "mars-linux").is_err());
        // Mismatched instance name rejected.
        assert!(parse_vm_record(&good, "other-vm").is_err());
    }

    #[test]
    fn parse_vm_network_profile_defaults_to_egress_and_refuses_duplicates() {
        // Missing network_profile keeps Lima's user-mode network (egress).
        assert_eq!(
            parse_vm_network_profile("created_by=mars-macos-setup\n").unwrap(),
            "egress"
        );
        assert_eq!(parse_vm_network_profile("").unwrap(), "egress");
        // Explicit none and unknown values are preserved verbatim.
        assert_eq!(
            parse_vm_network_profile("network_profile=none\n").unwrap(),
            "none"
        );
        assert_eq!(
            parse_vm_network_profile("network_profile = custom \n").unwrap(),
            "custom"
        );
        // A duplicate network_profile key is refused.
        assert!(
            parse_vm_network_profile("network_profile=none\nnetwork_profile=egress\n").is_err()
        );
    }

    #[test]
    fn validate_lima_guest_isolation_rejects_shared_fstypes_host_paths_and_agent_sock() {
        let mid = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let ok = serde_json::json!({
            "machine_id": mid,
            "ssh_auth_sock": null,
            "mounts": [
                {"mount_point": "/", "fstype": "ext4"},
                {"mount_point": "/run/user/501", "fstype": "tmpfs"}
            ]
        });
        assert!(validate_lima_guest_isolation(&serde_json::to_vec(&ok).unwrap(), mid).is_ok());

        // Mismatched machine_id rejected.
        assert!(validate_lima_guest_isolation(
            &serde_json::to_vec(&ok).unwrap(),
            "11111111111111111111111111111111"
        )
        .is_err());

        // Forwarded SSH agent rejected.
        let agent = serde_json::json!({
            "machine_id": mid,
            "ssh_auth_sock": "/tmp/ssh-agent.sock",
            "mounts": [{"mount_point": "/", "fstype": "ext4"}]
        });
        assert!(validate_lima_guest_isolation(&serde_json::to_vec(&agent).unwrap(), mid).is_err());

        // All seven forbidden shared filesystem types rejected regardless of mount point.
        for fstype in FORBIDDEN_SHARED_FSTYPES {
            let bad = serde_json::json!({
                "machine_id": mid,
                "ssh_auth_sock": null,
                "mounts": [{"mount_point": "/srv/data", "fstype": fstype}]
            });
            assert!(
                validate_lima_guest_isolation(&serde_json::to_vec(&bad).unwrap(), mid).is_err(),
                "expected rejection for fstype {fstype}"
            );
        }

        // Forbidden macOS host mount paths rejected.
        for path in [
            "/Users",
            "/Users/operator",
            "/mnt/mac/share",
            "/Volumes/Data",
        ] {
            let bad = serde_json::json!({
                "machine_id": mid,
                "ssh_auth_sock": null,
                "mounts": [{"mount_point": path, "fstype": "ext4"}]
            });
            assert!(
                validate_lima_guest_isolation(&serde_json::to_vec(&bad).unwrap(), mid).is_err(),
                "expected rejection for mount_point {path}"
            );
        }
    }

    #[test]
    fn lima_execution_command_label_and_setup_are_configured() {
        let exec = Execution {
            identity: Identity::Lima {
                instance: "mars-linux".into(),
            },
            executable: PathBuf::from("/opt/homebrew/bin/limactl"),
        };
        assert_eq!(exec.route_kind(), RouteKind::Lima);
        assert_eq!(exec.label(), "Local Lima · mars-linux");
        assert!(!exec.is_ssh());
        let cmd = exec.command();
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &args[..6],
            &[
                "shell",
                "--workdir",
                "/",
                "mars-linux",
                "--",
                "/usr/bin/python3"
            ]
        );
        let setup = exec.setup_command().unwrap();
        let setup_args: Vec<_> = setup
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(setup_args.last().map(String::as_str), Some("prepare"));
    }
}
