//! Read-only observation of a selected Scope source.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{
        hash_map::{Entry, RandomState},
        HashMap,
    },
    fs,
    hash::{BuildHasher, Hasher},
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::session_client::{capture, valid_topology_collections};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HTTP_HEADERS: u64 = 8 * 1024;
const MAX_HTTP_BODY: usize = 1024 * 1024;
const MAX_SOURCES: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScopeSourceInput {
    LocalRepo {
        repo_path: String,
        mars_bin: Option<String>,
    },
    LimaGuest {
        instance: String,
        guest_repo_path: String,
        guest_mars_bin: Option<String>,
    },
    ScopeHttp {
        base_url: String,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct ScopeSourceHandle {
    pub source_id: String,
    pub kind: &'static str,
    pub label: String,
}

#[derive(Debug, Serialize)]
pub struct ScopeRunsResponse {
    pub source_id: String,
    pub runs: Vec<ScopeRunSummary>,
}

#[derive(Debug, Serialize)]
pub struct ScopeTopologyError {
    code: &'static str,
    message: String,
}

impl From<String> for ScopeTopologyError {
    fn from(message: String) -> Self {
        Self {
            code: "topology_unavailable",
            message,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ScopeRunSummary {
    repo: String,
    #[serde(flatten)]
    fields: RunFields,
}

#[derive(Debug, Deserialize, Serialize)]
struct RunFields {
    family: String,
    run: String,
    // Older /api/projects producers omit lifecycle.
    #[serde(default = "unknown_lifecycle")]
    lifecycle: String,
    final_report_exists: bool,
    modified_unix_seconds: u64,
    event_count: u64,
    observed_coordination_depth: u64,
}

fn unknown_lifecycle() -> String {
    "unknown".into()
}

#[derive(Deserialize)]
struct CatalogRun {
    repo: Option<String>,
    #[serde(flatten)]
    fields: RunFields,
}

#[derive(Deserialize)]
struct CliCatalog {
    schema_version: u32,
    repo: String,
    runs: Vec<CatalogRun>,
}

#[derive(Deserialize)]
struct HttpCatalog {
    projects: Vec<HttpProject>,
}

#[derive(Deserialize)]
struct HttpProject {
    id: String,
    runs: Vec<CatalogRun>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeSource {
    Local {
        repo: PathBuf,
        mars: PathBuf,
    },
    Lima {
        limactl: PathBuf,
        instance: String,
        guest_repo: String,
        guest_mars: String,
    },
    Http(SocketAddr),
}

#[derive(Default)]
struct Registry {
    entries: HashMap<String, ScopeSource>,
    nonce: RandomState,
    sequence: u64,
}

#[derive(Clone, Default)]
pub struct ScopeSourceRegistry(Arc<Mutex<Registry>>);

impl ScopeSourceRegistry {
    fn open(&self, input: ScopeSourceInput) -> Result<ScopeSourceHandle, String> {
        let source = ScopeSource::validate(input)?;
        let (kind, label) = match &source {
            ScopeSource::Local { repo, .. } => ("local_repo", repo.display().to_string()),
            ScopeSource::Lima {
                instance,
                guest_repo,
                ..
            } => ("lima_guest", format!("{instance}: {guest_repo}")),
            ScopeSource::Http(address) => ("scope_http", format!("http://{address}")),
        };
        let mut registry = self
            .0
            .lock()
            .map_err(|_| "Scope source registry unavailable.")?;
        let source_id =
            if let Some((id, _)) = registry.entries.iter().find(|(_, saved)| *saved == &source) {
                id.clone()
            } else {
                if registry.entries.len() >= MAX_SOURCES {
                    return Err("Too many open Scope sources.".into());
                }
                loop {
                    registry.sequence = registry.sequence.wrapping_add(1);
                    let mut hash = registry.nonce.build_hasher();
                    hash.write_u64(registry.sequence);
                    let id = format!("scope-{:016x}", hash.finish());
                    if let Entry::Vacant(entry) = registry.entries.entry(id.clone()) {
                        entry.insert(source);
                        break id;
                    }
                }
            };
        Ok(ScopeSourceHandle {
            source_id,
            kind,
            label,
        })
    }

    fn get(&self, id: &str) -> Result<ScopeSource, String> {
        self.0
            .lock()
            .map_err(|_| "Scope source registry unavailable.")?
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| "Unknown Scope source. Open the source again.".into())
    }

    fn list_runs(&self, source_id: String) -> Result<ScopeRunsResponse, String> {
        let runs = self.get(&source_id)?.list_runs()?;
        Ok(ScopeRunsResponse { source_id, runs })
    }
}

fn valid_instance(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn valid_guest_path(value: &str) -> bool {
    value.starts_with('/') && value.len() <= 4096 && !value.chars().any(char::is_control)
}

fn valid_segment(value: &str) -> bool {
    valid_path_segment(value) && !value.starts_with('-')
}

fn valid_run_id(value: &str) -> bool {
    valid_path_segment(value) && !value.chars().any(char::is_whitespace)
}

fn valid_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '%'))
}

fn trusted_executable(candidate: &Path) -> Option<PathBuf> {
    if !candidate.is_absolute() {
        return None;
    }
    let path = fs::canonicalize(candidate).ok()?;
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        if (meta.uid() != 0 && meta.uid() != uid)
            || meta.mode() & 0o111 == 0
            || meta.mode() & 0o022 != 0
        {
            return None;
        }
        for parent in path.ancestors().skip(1) {
            let meta = fs::metadata(parent).ok()?;
            if (meta.uid() != 0 && meta.uid() != uid)
                || (meta.mode() & 0o022 != 0 && (meta.uid() != 0 || meta.mode() & 0o1000 == 0))
            {
                return None;
            }
        }
    }
    #[cfg(windows)]
    if !path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    Some(path)
}

fn executable_candidates(name: &str, bundled: bool) -> impl Iterator<Item = PathBuf> {
    let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let adjacent = bundled
        .then(std::env::current_exe)
        .and_then(Result::ok)
        .and_then(|exe| exe.parent().map(|dir| dir.join(&name)));
    let candidates =
        std::env::var_os("PATH").map(|path| std::env::split_paths(&path).collect::<Vec<_>>());
    let standard = [
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    adjacent.into_iter().chain(
        candidates
            .into_iter()
            .flatten()
            .chain(standard)
            .filter(|dir| dir.is_absolute())
            .map(move |dir| dir.join(&name)),
    )
}

fn lima_running(limactl: &Path, instance: &str) -> Result<bool, String> {
    #[derive(Deserialize)]
    struct Instance {
        name: String,
        status: String,
    }

    let mut command = Command::new(limactl);
    command.args(["list", "--json", "--", instance]);
    let bytes = cli_output(command, PROBE_TIMEOUT)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| "Invalid Lima instance list.")?;
    let mut found = None;
    for line in raw.lines().filter(|line| !line.trim().is_empty()) {
        let item: Instance =
            serde_json::from_str(line).map_err(|_| "Invalid Lima instance list.")?;
        if item.name != instance || found.is_some() {
            return Err("Unexpected Lima instance list.".into());
        }
        found = Some(item.status == "Running");
    }
    Ok(found == Some(true))
}

impl ScopeSource {
    fn validate(input: ScopeSourceInput) -> Result<Self, String> {
        match input {
            ScopeSourceInput::LocalRepo {
                repo_path,
                mars_bin,
            } => {
                let path = Path::new(&repo_path);
                if !path.is_absolute() || repo_path.chars().any(char::is_control) {
                    return Err("Select an absolute local repository directory.".into());
                }
                let repo = fs::canonicalize(path)
                    .map_err(|_| "Local repository directory unavailable.")?;
                if !repo.is_dir() {
                    return Err("Select an existing local repository directory.".into());
                }
                let mars = match mars_bin {
                    Some(path) => trusted_executable(Path::new(&path)),
                    None => executable_candidates("mars", true)
                        .filter_map(|path| trusted_executable(&path))
                        .find(|path| !path.starts_with(&repo)),
                }
                .ok_or("Select a trusted installed MARS executable.")?;
                Ok(Self::Local { repo, mars })
            }
            ScopeSourceInput::LimaGuest {
                instance,
                guest_repo_path,
                guest_mars_bin,
            } => {
                if !valid_instance(&instance)
                    || !valid_guest_path(&guest_repo_path)
                    || guest_mars_bin
                        .as_deref()
                        .is_some_and(|path| !valid_guest_path(path))
                {
                    return Err("Use a valid Lima instance name and absolute guest paths.".into());
                }
                let limactl = executable_candidates("limactl", false)
                    .find_map(|path| trusted_executable(&path))
                    .ok_or("A trusted limactl executable is unavailable.")?;
                if !lima_running(&limactl, &instance)? {
                    return Err("The selected Lima instance is not running.".into());
                }
                Ok(Self::Lima {
                    limactl,
                    instance,
                    guest_repo: guest_repo_path,
                    guest_mars: guest_mars_bin.unwrap_or_else(|| "mars".into()),
                })
            }
            ScopeSourceInput::ScopeHttp { base_url } => {
                Ok(Self::Http(loopback_address(&base_url)?))
            }
        }
    }

    fn command(&self) -> Result<Command, String> {
        let checked = |path: &Path| {
            trusted_executable(path)
                .filter(|canonical| canonical == path)
                .map(Command::new)
                .ok_or_else(|| {
                    "The installed Scope executable changed. Open the source again.".to_owned()
                })
        };
        match self {
            Self::Local { mars, .. } => checked(mars),
            Self::Lima {
                limactl,
                instance,
                guest_mars,
                ..
            } => {
                let mut command = checked(limactl)?;
                command.args(["shell", instance, "--", guest_mars]);
                Ok(command)
            }
            Self::Http(_) => Err("Expected a CLI Scope source.".into()),
        }
    }

    fn cli_scope(&self, action: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        let help = |prefix: &[&str], expected: &str| -> Result<(), String> {
            let mut cmd = self.command()?;
            cmd.args(prefix).arg("--help");
            let help = cli_output(cmd, PROBE_TIMEOUT)?;
            if !String::from_utf8_lossy(&help).lines().any(|line| {
                line.strip_prefix("  ").is_some_and(|body| {
                    body.split_once(char::is_whitespace)
                        .is_some_and(|(name, _)| name == expected)
                })
            }) {
                return Err("Installed MARS does not advertise the required Scope command.".into());
            }
            Ok(())
        };
        help(&[], "scope")?;
        help(&["scope"], action)?;

        let repo = match self {
            Self::Local { repo, .. } => repo.as_os_str(),
            Self::Lima { guest_repo, .. } => guest_repo.as_ref(),
            Self::Http(_) => return Err("Expected a CLI Scope source.".into()),
        };
        let mut command = self.command()?;
        command
            .args(["scope", action, "--repo"])
            .arg(repo)
            .args(args)
            .arg("--json");
        cli_output(command, REQUEST_TIMEOUT)
    }

    fn list_runs(&self) -> Result<Vec<ScopeRunSummary>, String> {
        match self {
            Self::Http(address) => {
                let catalog: HttpCatalog = decode_json(&http_get(*address, "/api/projects")?)?;
                let mut result = Vec::new();
                for project in catalog.projects {
                    result.extend(project_runs(&project.id, project.runs)?);
                }
                Ok(result)
            }
            _ => {
                let catalog: CliCatalog = decode_json(&self.cli_scope("runs", &[])?)?;
                if catalog.schema_version != 1 {
                    return Err("Unsupported Scope runs schema.".into());
                }
                project_runs(&catalog.repo, catalog.runs)
            }
        }
    }

    fn get_topology(
        &self,
        repo: &str,
        family: &str,
        run: &str,
    ) -> Result<Value, ScopeTopologyError> {
        if !valid_segment(repo) || !valid_segment(family) || !valid_run_id(run) {
            return Err(ScopeTopologyError {
                code: "invalid_run_id",
                message: "Invalid Scope run identity.".into(),
            });
        }
        let bytes = match self {
            Self::Http(address) => {
                let path = format!(
                    "/api/runs/{}/{}/{}/topology",
                    encode_segment(repo),
                    encode_segment(family),
                    encode_segment(run)
                );
                http_get(*address, &path)?
            }
            _ => self.cli_scope(
                "topology",
                &[
                    "--family",
                    family,
                    &format!("--run={run}"),
                    "--projection",
                    "local",
                ],
            )?,
        };
        let topology: Value = decode_json(&bytes)?;
        if topology["schema_version"].as_u64() != Some(1)
            || !matches!(
                (self, topology["projection"].as_str()),
                (_, Some("local")) | (Self::Http(_), Some("workbench"))
            )
            || topology["key"]["repo"].as_str() != Some(repo)
            || topology["key"]["family"].as_str() != Some(family)
            || topology["key"]["run"].as_str() != Some(run)
        {
            return Err(ScopeTopologyError {
                code: "invalid_topology",
                message: "Scope returned topology for an unexpected schema, projection or run."
                    .into(),
            });
        }
        if !valid_topology_collections(&topology) {
            return Err(ScopeTopologyError {
                code: "invalid_topology",
                message:
                    "Scope topology requires nodes, waves and reviews arrays and a coverage object."
                        .into(),
            });
        }
        Ok(topology)
    }
}

fn project_runs(repo: &str, runs: Vec<CatalogRun>) -> Result<Vec<ScopeRunSummary>, String> {
    if !valid_segment(repo) {
        return Err("Invalid Scope repository identity.".into());
    }
    runs.into_iter()
        .map(|row| {
            if row.repo.as_deref().is_some_and(|id| id != repo)
                || !valid_segment(&row.fields.family)
                || !valid_run_id(&row.fields.run)
            {
                return Err("Invalid Scope run identity.".into());
            }
            Ok(ScopeRunSummary {
                repo: repo.into(),
                fields: row.fields,
            })
        })
        .collect()
}

fn cli_output(command: Command, timeout: Duration) -> Result<Vec<u8>, String> {
    let captured = capture(command, Vec::new(), timeout).map_err(|error| error.message)?;
    if captured.exit != Some(0) {
        return Err("Scope observation command failed.".into());
    }
    Ok(captured.stdout)
}

fn decode_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|_| "Scope returned invalid JSON.".into())
}

fn loopback_address(url: &str) -> Result<SocketAddr, String> {
    let invalid = || "Use http://127.0.0.1:<port> or http://[::1]:<port> for Scope.";
    let origin = url.strip_prefix("http://").ok_or_else(invalid)?;
    let (host, port) = origin.rsplit_once(':').ok_or_else(invalid)?;
    let ip = match host {
        "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "[::1]" => IpAddr::V6(Ipv6Addr::LOCALHOST),
        _ => return Err(invalid().into()),
    };
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid().into());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(invalid)?;
    Ok(SocketAddr::new(ip, port))
}

fn encode_segment(segment: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

struct DeadlineReader(TcpStream, Instant);
impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(remaining(self.1)?))?;
        self.0.read(buf)
    }
}

fn http_get(address: SocketAddr, path: &str) -> Result<Vec<u8>, String> {
    // A numeric SocketAddr and a single GET keep proxies, DNS and redirects
    // out of this route. Scope serves ordinary Content-Length JSON responses.
    let error = "Scope HTTP request failed or exceeded its deadline.";
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&address, REQUEST_TIMEOUT).map_err(|_| error)?;
    stream
        .set_write_timeout(Some(remaining(deadline).map_err(|_| error)?))
        .map_err(|_| error)?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).map_err(|_| error)?;

    let mut reader = BufReader::new(DeadlineReader(stream, deadline));
    let mut headers = (&mut reader).take(MAX_HTTP_HEADERS);
    let mut line = String::new();
    headers.read_line(&mut line).map_err(|_| error)?;
    let invalid_headers = "Scope HTTP returned invalid or oversized response headers.";
    let mut status = line
        .strip_suffix("\r\n")
        .ok_or(invalid_headers)?
        .split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
        return Err("Scope HTTP did not return 200 OK.".into());
    }
    let mut content_length = None;
    loop {
        line.clear();
        headers.read_line(&mut line).map_err(|_| error)?;
        if line == "\r\n" {
            break;
        }
        let (name, value) = line
            .strip_suffix("\r\n")
            .and_then(|line| line.split_once(':'))
            .ok_or(invalid_headers)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid_headers.into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            let size = value.trim().parse::<usize>().map_err(|_| invalid_headers)?;
            if content_length.replace(size).is_some() {
                return Err(invalid_headers.into());
            }
        }
    }
    let length = content_length.ok_or(invalid_headers)?;
    if length > MAX_HTTP_BODY {
        return Err("Scope HTTP response exceeded its body limit.".into());
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|_| error)?;
    remaining(deadline).map_err(|_| error)?;
    Ok(body)
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_open_source(
    source: ScopeSourceInput,
    state: tauri::State<'_, ScopeSourceRegistry>,
) -> Result<ScopeSourceHandle, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.open(source))
        .await
        .map_err(|_| "Scope source lookup failed.")?
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_list_runs(
    source_id: String,
    state: tauri::State<'_, ScopeSourceRegistry>,
) -> Result<ScopeRunsResponse, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.list_runs(source_id))
        .await
        .map_err(|_| "Scope run listing failed.")?
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_get_topology(
    source_id: String,
    repo: String,
    family: String,
    run: String,
    state: tauri::State<'_, ScopeSourceRegistry>,
) -> Result<Value, ScopeTopologyError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        state.get(&source_id)?.get_topology(&repo, &family, &run)
    })
    .await
    .map_err(|_| "Scope topology lookup failed.".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{ffi::OsStr, net::TcpListener, thread};

    fn http_fixture(replies: Vec<(String, String)>) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(4);
            for (expected, response) in replies {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("Scope test request missing: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, format!("GET {expected} HTTP/1.1\r\n"));
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
                }
                assert!(headers.contains(&format!("Host: {address}\r\n")));
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        (address, worker)
    }

    fn response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn loopback_http_flattens_projects_and_selects_encoded_topology_route() {
        let catalog = r#"{
            "projects": [
                {"id":"repo name","path":"/private/repo","runs":[
                    {"family":"o2","run":"-run+1","lifecycle":"running","final_report_exists":false,
                     "modified_unix_seconds":123,"event_count":5,"observed_coordination_depth":2}
                ]},
                {"id":"older","runs":[
                    {"family":"o2","run":"run-0","final_report_exists":true,
                     "modified_unix_seconds":98,"event_count":2,"observed_coordination_depth":1}
                ]}
            ]
        }"#;
        let topology = r#"{"schema_version":1,"projection":"workbench",
            "key":{"repo":"repo name","family":"o2","run":"-run+1"},
            "nodes":[],"waves":[],"reviews":[],"coverage":{}}"#;
        let (address, worker) = http_fixture(vec![
            ("/api/projects".into(), response(catalog)),
            (
                "/api/runs/repo%20name/o2/-run%2B1/topology".into(),
                response(topology),
            ),
        ]);
        let registry = ScopeSourceRegistry::default();
        let open = || {
            registry.open(ScopeSourceInput::ScopeHttp {
                base_url: format!("http://{address}"),
            })
        };
        let handle = open().unwrap();
        assert_eq!(handle.kind, "scope_http");
        assert_eq!(handle.source_id, open().unwrap().source_id);
        let list = registry.list_runs(handle.source_id.clone()).unwrap();
        let listed = serde_json::to_value(list).unwrap();
        assert_eq!(listed["source_id"], handle.source_id);
        assert_eq!(listed["runs"][0]["repo"], "repo name");
        assert_eq!(listed["runs"][0]["run"], "-run+1");
        assert_eq!(listed["runs"][0]["lifecycle"], "running");
        assert_eq!(listed["runs"][1]["lifecycle"], "unknown");
        assert!(!listed.to_string().contains("/private/repo"));
        let source = registry.get(&handle.source_id).unwrap();
        assert!(source
            .get_topology("repo name", "o2", "../injected")
            .is_err());
        assert_eq!(
            source.get_topology("repo name", "o2", "-run+1").unwrap(),
            serde_json::from_str::<Value>(topology).unwrap()
        );
        worker.join().unwrap();
        assert!(registry.get("scope-unissued").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cli_topology_passes_a_leading_hyphen_run_id_in_equals_form() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let repo = fs::canonicalize(temp.path()).unwrap();
        let mars = repo.join("mars");
        fs::write(
            &mars,
            r#"#!/bin/sh
case "$*" in
    "--help") printf '  scope Help\n' ;;
    "scope --help") printf '  topology Help\n' ;;
    *) [ "$#" = 10 ] && [ "$7" = "--run=-run" ] || exit 1
       printf '%s\n' '{"schema_version":1,"projection":"local","key":{"repo":"repo","family":"o2","run":"-run"},"nodes":[],"waves":[],"reviews":[],"coverage":{}}' ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&mars, fs::Permissions::from_mode(0o700)).unwrap();
        let source = ScopeSource::Local { repo, mars };
        assert_eq!(
            source.get_topology("repo", "o2", "-run").unwrap()["key"]["run"],
            "-run"
        );
    }

    #[test]
    fn topology_rejects_missing_or_mistyped_collections() {
        for (field, wrong_type) in [
            ("nodes", json!({})),
            ("waves", json!({})),
            ("reviews", json!({})),
            ("coverage", json!([])),
        ] {
            let mut topology = json!({
                "schema_version": 1, "projection": "workbench",
                "key": {"repo": "repo", "family": "o2", "run": "run"},
                "nodes": [], "waves": [], "reviews": [], "coverage": {}
            });
            topology.as_object_mut().unwrap().remove(field);
            let missing = response(&topology.to_string());
            topology[field] = wrong_type;
            let mistyped = response(&topology.to_string());
            let path = "/api/runs/repo/o2/run/topology";
            let (address, worker) =
                http_fixture(vec![(path.into(), missing), (path.into(), mistyped)]);
            let source = ScopeSource::Http(address);
            for _ in 0..2 {
                let error = source.get_topology("repo", "o2", "run").unwrap_err();
                assert_eq!(error.code, "invalid_topology", "{field}");
            }
            worker.join().unwrap();
        }
    }

    #[test]
    fn strict_loopback_urls_and_path_segments() {
        for valid in ["http://127.0.0.1:7878", "http://[::1]:7878"] {
            assert!(loopback_address(valid).unwrap().ip().is_loopback());
        }
        for bad in [
            "https://127.0.0.1:7878",
            "http://127.0.0.2:7878",
            "http://192.0.2.1:7878",
            "http://localhost:7878",
            "http://127.1:7878",
            "http://2130706433:7878",
            "http://[::ffff:127.0.0.1]:7878",
            "http://[::1%0]:7878",
            "http://[::]:7878",
            "http://user@127.0.0.1:7878",
            "http://127.0.0.1:7878@localhost:80",
            "http://127.0.0.1:7878/base",
            "http://127.0.0.1:7878?x",
            "http://127.0.0.1:7878#x",
            "http://127.0.0.1:7878\n",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:+1",
            "http://127.0.0.1:65536",
        ] {
            assert!(loopback_address(bad).is_err(), "accepted {bad:?}");
        }
        for bad in [
            "", ".", "..", "-flag", "path/to", "path\\to", "%2e%2e", "x\ny",
        ] {
            assert!(!valid_segment(bad), "accepted {bad:?}");
        }
        assert!(valid_run_id("-flag"));
        for bad in [
            "", ".", "..", "path/to", "path\\to", "%2e%2e", "x\0y", "x\ny", "x y",
        ] {
            assert!(!valid_run_id(bad), "accepted {bad:?}");
        }
    }

    #[test]
    fn http_rejects_redirects_and_oversized_or_unframed_bodies() {
        for reply in [
            "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1:1/\r\nContent-Length: 0\r\n\r\n"
                .into(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_HTTP_BODY + 1
            ),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n{}".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{}".into(),
        ] {
            let (address, worker) = http_fixture(vec![("/api/projects".into(), reply)]);
            assert!(http_get(address, "/api/projects").is_err());
            worker.join().unwrap();
        }
    }

    #[test]
    fn lima_validates_instance_and_guest_paths_and_preserves_argument_boundaries() {
        assert!(valid_instance("mars-linux_1"));
        for bad in ["", "-start", "mars.linux", "x/y", "x y", "x\ny"] {
            assert!(!valid_instance(bad));
        }
        for bad in ["mars", "./mars", "C:/mars", "/a\0b", "/home/x\n"] {
            assert!(!valid_guest_path(bad));
        }
        assert!(valid_guest_path("/home/guest repo"));
        for input in [
            ScopeSourceInput::LimaGuest {
                instance: "--start".into(),
                guest_repo_path: "/repo".into(),
                guest_mars_bin: None,
            },
            ScopeSourceInput::LimaGuest {
                instance: "mars-linux".into(),
                guest_repo_path: "relative".into(),
                guest_mars_bin: None,
            },
            ScopeSourceInput::LimaGuest {
                instance: "mars-linux".into(),
                guest_repo_path: "/repo".into(),
                guest_mars_bin: Some("mars".into()),
            },
        ] {
            assert!(ScopeSource::validate(input)
                .unwrap_err()
                .contains("absolute guest paths"));
        }
        let fixture = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let source = ScopeSource::Lima {
            limactl: fixture.clone(),
            instance: "mars-linux".into(),
            guest_repo: "/home/guest repo".into(),
            guest_mars: "/home/guest bin/mars".into(),
        };
        let command = source.command().unwrap();
        assert_eq!(command.get_program(), fixture.as_os_str());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["shell", "mars-linux", "--", "/home/guest bin/mars"].map(OsStr::new)
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_repo_validates_canonical_directory_and_executable() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path().join("mars");
        fs::write(&fixture, "#!/bin/sh\n").unwrap();
        let repo = temp.path().join("repo");
        let alias = temp.path().join("repo-link");
        fs::create_dir(&repo).unwrap();
        symlink(&repo, &alias).unwrap();
        let local = |repo: &Path, mars: &Path| ScopeSourceInput::LocalRepo {
            repo_path: repo.display().to_string(),
            mars_bin: Some(mars.display().to_string()),
        };
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ScopeSource::validate(local(&repo, &fixture)).is_err());
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o722)).unwrap();
        assert!(ScopeSource::validate(local(&repo, &fixture)).is_err());
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ScopeSource::validate(local(&fixture, &fixture)).is_err());
        let source = ScopeSource::validate(local(&alias, &fixture)).unwrap();
        assert_eq!(
            source,
            ScopeSource::Local {
                repo: fs::canonicalize(&repo).unwrap(),
                mars: fs::canonicalize(&fixture).unwrap()
            }
        );
    }
}
