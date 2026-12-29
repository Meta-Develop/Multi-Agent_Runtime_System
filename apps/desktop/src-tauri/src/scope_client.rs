//! Read-only observation of a selected Scope source.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{
        hash_map::{Entry, RandomState},
        HashMap, HashSet,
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
const DISCOVERY_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const DISCOVERY_HTTP_READ_TIMEOUT: Duration = Duration::from_millis(1500);
const DISCOVERY_LIMA_LIST_TIMEOUT: Duration = Duration::from_millis(1500);
const DISCOVERY_LIMA_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const DISCOVERY_CLI_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_GIT_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_HTTP_HEADERS: u64 = 8 * 1024;
const MAX_HTTP_BODY: usize = 1024 * 1024;
const MAX_SOURCES: usize = 256;
const MAX_WATCHED_PROJECTS: usize = 64;
const MAX_LOCAL_SCAN_DIRS: usize = 64;
const MAX_LOCAL_SCAN_DEPTH: usize = 2;
const WATCHED_PROJECTS_FILE: &str = "watched_projects.json";
const DEFAULT_SCOPE_HTTP_PORT: u16 = 7878;

const LIMA_DISCOVERY_SCRIPT: &str = r#"MARS_BIN=""
if [ -x /usr/local/bin/mars ]; then
  MARS_BIN=/usr/local/bin/mars
else
  MARS_BIN=$(command -v mars 2>/dev/null || true)
fi
printf 'MARS=%s\n' "$MARS_BIN"
[ -n "$MARS_BIN" ] || exit 0
{
  for d in "$HOME"/mars-bridge-sessions/*/repo "$HOME"/mars-host-repos/* "$HOME"/mars-work/* "$HOME"/mars-work/*/* "$HOME"/repos/*; do
    [ -d "$d/.mars" ] || continue
    found=0
    for r in "$d"/.mars/*/runs; do
      if [ -d "$r" ]; then
        found=1
        break
      fi
    done
    [ "$found" = 1 ] || continue
    mt=$(stat -c %Y "$d/.mars" 2>/dev/null || echo 0)
    printf '%s\t%s\n' "$mt" "$d"
  done
} | sort -rn | awk -F '\t' '!seen[$2]++' | head -n 24 | while IFS=$(printf '\t') read -r _mt dir; do
  [ -n "$dir" ] || continue
  remote=$(git -C "$dir" remote get-url origin 2>/dev/null || true)
  printf 'REPO_START\t%s\t%s\n' "$dir" "$remote"
  "$MARS_BIN" scope runs --repo "$dir" --json 2>/dev/null || true
  printf '\nREPO_END\n'
done
"#;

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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchedProject {
    pub path: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredProject {
    pub project_id: String,
    pub name: String,
    pub location_label: String,
    pub source_kind: String,
    pub path: String,
    pub watched: bool,
    pub run_count: usize,
    pub active_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredRun {
    pub source_id: String,
    pub source_kind: String,
    pub source_label: String,
    pub project_id: String,
    pub project_name: String,
    pub repo: String,
    pub family: String,
    pub run: String,
    pub lifecycle: String,
    pub final_report_exists: bool,
    pub modified_unix_seconds: u64,
    pub event_count: u64,
    pub observed_coordination_depth: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredRunsResponse {
    pub projects: Vec<DiscoveredProject>,
    pub runs: Vec<DiscoveredRun>,
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
struct HttpProject {
    id: String,
    #[serde(default)]
    path: Option<String>,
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
        self.register_source(source)
    }

    fn register_source(&self, source: ScopeSource) -> Result<ScopeSourceHandle, String> {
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
    http_get_with_timeouts(address, path, REQUEST_TIMEOUT, REQUEST_TIMEOUT)
}

fn http_get_with_timeouts(
    address: SocketAddr,
    path: &str,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<Vec<u8>, String> {
    // A numeric SocketAddr and a single GET keep proxies, DNS and redirects
    // out of this route. Scope serves ordinary Content-Length JSON responses.
    let error = "Scope HTTP request failed or exceeded its deadline.";
    let mut stream = TcpStream::connect_timeout(&address, connect_timeout).map_err(|_| error)?;
    let deadline = Instant::now() + read_timeout;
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

fn watched_projects_path() -> Result<PathBuf, String> {
    crate::paths::project_dirs()
        .map(|dirs| dirs.data_dir().join(WATCHED_PROJECTS_FILE))
        .ok_or_else(|| "Application data directory is unavailable.".to_owned())
}

fn list_watched_projects_at(store_path: &Path) -> Result<Vec<WatchedProject>, String> {
    let bytes = match fs::read(store_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("Could not read watched projects list.".to_owned()),
    };
    let projects: Vec<WatchedProject> = serde_json::from_slice(&bytes)
        .map_err(|_| "Watched projects file contains invalid JSON.".to_owned())?;
    if projects.len() > MAX_WATCHED_PROJECTS {
        return Err("Watched projects list exceeds the maximum allowed entries.".to_owned());
    }
    Ok(projects)
}

fn save_watched_projects_at(store_path: &Path, projects: &[WatchedProject]) -> Result<(), String> {
    if projects.len() > MAX_WATCHED_PROJECTS {
        return Err("Watched projects list exceeds the maximum allowed entries.".to_owned());
    }
    let mut bytes = serde_json::to_vec_pretty(projects)
        .map_err(|_| "Could not serialize watched projects.".to_owned())?;
    bytes.push(b'\n');
    if let Some(parent) = store_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::fsx::create_dir_all_private(parent)
            .map_err(|_| "Could not create watched projects directory.".to_owned())?;
    }
    crate::fsx::write_atomic(store_path, &bytes)
        .map_err(|_| "Could not save watched projects.".to_owned())
}

fn add_watched_project_at(store_path: &Path, repo_path: &str) -> Result<WatchedProject, String> {
    let trimmed = repo_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err("Select an absolute local project directory.".to_owned());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("Select an absolute local project directory.".to_owned());
    }
    let canonical = fs::canonicalize(path)
        .map_err(|_| "Selected project directory does not exist.".to_owned())?;
    if !canonical.is_dir() {
        return Err("Selected project path is not a directory.".to_owned());
    }
    let canonical_str = canonical.to_string_lossy().into_owned();
    let name = resolve_local_project_name(&canonical);
    let mut projects = list_watched_projects_at(store_path)?;
    if let Some(existing) = projects.iter().find(|item| item.path == canonical_str) {
        return Ok(existing.clone());
    }
    if projects.len() >= MAX_WATCHED_PROJECTS {
        return Err(format!(
            "Cannot watch more than {MAX_WATCHED_PROJECTS} projects."
        ));
    }
    let entry = WatchedProject {
        path: canonical_str,
        name,
    };
    projects.push(entry.clone());
    save_watched_projects_at(store_path, &projects)?;
    Ok(entry)
}

fn remove_watched_project_at(
    store_path: &Path,
    repo_path: &str,
) -> Result<Vec<WatchedProject>, String> {
    let trimmed = repo_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err("Invalid project path.".to_owned());
    }
    let canonical_target = fs::canonicalize(Path::new(trimmed))
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let mut projects = list_watched_projects_at(store_path)?;
    let before = projects.len();
    projects.retain(|item| {
        item.path != trimmed
            && canonical_target
                .as_deref()
                .is_none_or(|canonical| item.path != canonical)
    });
    if projects.len() != before {
        save_watched_projects_at(store_path, &projects)?;
    }
    Ok(projects)
}

fn project_name_from_git_remote(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let without_git = trimmed
        .strip_suffix(".git")
        .or_else(|| trimmed.strip_suffix(".GIT"))
        .unwrap_or(trimmed);
    let segment = without_git.rsplit(['/', ':']).next()?.trim();
    if segment.is_empty()
        || segment == "repo"
        || segment == "."
        || segment == ".."
        || segment.chars().any(char::is_control)
    {
        return None;
    }
    Some(segment.to_owned())
}

fn strip_trailing_hex_hash(name: &str) -> &str {
    if let Some((prefix, suffix)) = name.rsplit_once('-') {
        if !prefix.is_empty()
            && (6..=64).contains(&suffix.len())
            && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return prefix;
        }
    }
    name
}

fn project_name_from_path(path: &str) -> String {
    let parts: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect();
    let Some(&last) = parts.last() else {
        return "unknown".to_owned();
    };
    if last == "repo" && parts.len() >= 2 {
        let parent = parts[parts.len() - 2];
        if !matches!(
            parent,
            "mars-bridge-sessions" | "mars-host-repos" | "mars-work" | "repos" | "home"
        ) {
            return strip_trailing_hex_hash(parent).to_owned();
        }
    }
    strip_trailing_hex_hash(last).to_owned()
}

fn resolve_project_name(path: &str, git_remote: Option<&str>) -> String {
    git_remote
        .and_then(project_name_from_git_remote)
        .unwrap_or_else(|| project_name_from_path(path))
}

fn resolve_local_project_name(dir: &Path) -> String {
    let git_remote = executable_candidates("git", false)
        .find_map(|path| trusted_executable(&path))
        .and_then(|git| {
            let mut command = Command::new(git);
            command
                .arg("-C")
                .arg(dir)
                .args(["remote", "get-url", "origin"]);
            let output = capture(command, Vec::new(), DISCOVERY_GIT_TIMEOUT).ok()?;
            if output.exit != Some(0) {
                return None;
            }
            String::from_utf8(output.stdout).ok()
        });
    resolve_project_name(&dir.to_string_lossy(), git_remote.as_deref())
}

fn is_active_lifecycle(lifecycle: &str) -> bool {
    matches!(
        lifecycle,
        "running" | "retrying" | "admitted" | "awaiting_human" | "planned" | "parked"
    )
}

fn finalize_discovery(
    mut projects_by_id: HashMap<String, DiscoveredProject>,
    runs: Vec<DiscoveredRun>,
    warnings: Vec<String>,
) -> DiscoveredRunsResponse {
    let mut deduped: HashMap<(String, String, String, String, String), DiscoveredRun> =
        HashMap::new();
    for run in runs {
        let key = (
            run.source_kind.clone(),
            run.project_id.clone(),
            run.repo.clone(),
            run.family.clone(),
            run.run.clone(),
        );
        match deduped.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(run);
            }
            Entry::Occupied(mut entry) => {
                if run.modified_unix_seconds > entry.get().modified_unix_seconds {
                    entry.insert(run);
                }
            }
        }
    }

    let mut runs: Vec<DiscoveredRun> = deduped.into_values().collect();
    runs.sort_by(|left, right| {
        is_active_lifecycle(&right.lifecycle)
            .cmp(&is_active_lifecycle(&left.lifecycle))
            .then_with(|| right.modified_unix_seconds.cmp(&left.modified_unix_seconds))
            .then_with(|| left.project_name.cmp(&right.project_name))
            .then_with(|| left.repo.cmp(&right.repo))
            .then_with(|| left.family.cmp(&right.family))
            .then_with(|| left.run.cmp(&right.run))
    });

    for project in projects_by_id.values_mut() {
        project.run_count = 0;
        project.active_count = 0;
    }
    for run in &runs {
        if let Some(project) = projects_by_id.get_mut(&run.project_id) {
            project.run_count += 1;
            if is_active_lifecycle(&run.lifecycle) {
                project.active_count += 1;
            }
        }
    }

    let mut projects: Vec<DiscoveredProject> = projects_by_id.into_values().collect();
    projects.sort_by(|left, right| {
        right
            .active_count
            .cmp(&left.active_count)
            .then_with(|| right.run_count.cmp(&left.run_count))
            .then_with(|| right.watched.cmp(&left.watched))
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.project_id.cmp(&right.project_id))
    });

    DiscoveredRunsResponse {
        projects,
        runs,
        warnings,
    }
}

fn discover_http_source(
    registry: &ScopeSourceRegistry,
    address: SocketAddr,
    projects: &mut HashMap<String, DiscoveredProject>,
    runs: &mut Vec<DiscoveredRun>,
    warnings: &mut Vec<String>,
) {
    let Ok(bytes) = http_get_with_timeouts(
        address,
        "/api/projects",
        DISCOVERY_HTTP_CONNECT_TIMEOUT,
        DISCOVERY_HTTP_READ_TIMEOUT,
    ) else {
        return;
    };
    let catalog: HttpCatalog = match decode_json(&bytes) {
        Ok(catalog) => catalog,
        Err(error) => {
            warnings.push(format!("Loopback Scope HTTP ({address}): {error}"));
            return;
        }
    };
    let handle = match registry.register_source(ScopeSource::Http(address)) {
        Ok(handle) => handle,
        Err(error) => {
            warnings.push(format!("Loopback Scope HTTP ({address}): {error}"));
            return;
        }
    };
    let source_label = format!("HTTP · {address}");
    let location_label = format!("Scope HTTP ({address})");
    for project in catalog.projects {
        let project_id = format!("http:{address}:{}", project.id);
        let project_name = project
            .path
            .as_deref()
            .map(project_name_from_path)
            .unwrap_or_else(|| strip_trailing_hex_hash(&project.id).to_owned());
        let project_path = project
            .path
            .unwrap_or_else(|| format!("http://{address}/{}", project.id));
        match project_runs(&project.id, project.runs) {
            Ok(summaries) => {
                projects
                    .entry(project_id.clone())
                    .or_insert_with(|| DiscoveredProject {
                        project_id: project_id.clone(),
                        name: project_name.clone(),
                        location_label: location_label.clone(),
                        source_kind: "scope_http".to_owned(),
                        path: project_path,
                        watched: false,
                        run_count: 0,
                        active_count: 0,
                    });
                for summary in summaries {
                    runs.push(DiscoveredRun {
                        source_id: handle.source_id.clone(),
                        source_kind: "scope_http".to_owned(),
                        source_label: source_label.clone(),
                        project_id: project_id.clone(),
                        project_name: project_name.clone(),
                        repo: summary.repo,
                        family: summary.fields.family,
                        run: summary.fields.run,
                        lifecycle: summary.fields.lifecycle,
                        final_report_exists: summary.fields.final_report_exists,
                        modified_unix_seconds: summary.fields.modified_unix_seconds,
                        event_count: summary.fields.event_count,
                        observed_coordination_depth: summary.fields.observed_coordination_depth,
                    });
                }
            }
            Err(error) => warnings.push(format!(
                "Loopback Scope HTTP ({address}) project `{}`: {error}",
                project.id
            )),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct LimaProbedRepo {
    guest_repo: String,
    git_remote: Option<String>,
    runs_json: String,
}

#[derive(Debug, PartialEq, Eq)]
struct LimaProbeResult {
    mars_bin: Option<String>,
    repos: Vec<LimaProbedRepo>,
}

fn parse_lima_probe_output(stdout: &str) -> LimaProbeResult {
    let mut mars_bin = None;
    let mut repos = Vec::new();
    let mut current: Option<(String, Option<String>, String)> = None;

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("MARS=") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && (trimmed == "mars" || valid_guest_path(trimmed)) {
                mars_bin = Some(trimmed.to_owned());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("REPO_START\t") {
            let (dir, remote) = match rest.split_once('\t') {
                Some((dir, remote)) => (
                    dir.trim(),
                    (!remote.trim().is_empty()).then(|| remote.trim().to_owned()),
                ),
                None => (rest.trim(), None),
            };
            if valid_guest_path(dir) {
                current = Some((dir.to_owned(), remote, String::new()));
            } else {
                current = None;
            }
            continue;
        }
        if line == "REPO_END" {
            if let Some((guest_repo, git_remote, runs_json)) = current.take() {
                let trimmed_json = runs_json.trim().to_owned();
                if !trimmed_json.is_empty() {
                    repos.push(LimaProbedRepo {
                        guest_repo,
                        git_remote,
                        runs_json: trimmed_json,
                    });
                }
            }
            continue;
        }
        if let Some((_, _, ref mut body)) = current {
            if !body.is_empty() {
                body.push('\n');
            }
            body.push_str(line);
        }
    }

    LimaProbeResult { mars_bin, repos }
}

fn list_running_lima_instances(limactl: &Path) -> Result<Vec<String>, String> {
    #[derive(Deserialize)]
    struct Instance {
        name: String,
        status: String,
    }

    let mut command = Command::new(limactl);
    command.args(["list", "--json"]);
    let bytes = cli_output(command, DISCOVERY_LIMA_LIST_TIMEOUT)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| "Invalid Lima instance list.")?;
    let mut instances = Vec::new();
    for line in raw.lines().filter(|line| !line.trim().is_empty()) {
        if let Ok(item) = serde_json::from_str::<Instance>(line) {
            if item.status == "Running" && valid_instance(&item.name) {
                instances.push(item.name);
            }
        }
    }
    instances.sort_by_key(|name| match name.as_str() {
        "mars-runtime" => 0u8,
        "mars-linux" => 1u8,
        _ => 2u8,
    });
    Ok(instances)
}

fn discover_lima_sources(
    registry: &ScopeSourceRegistry,
    projects: &mut HashMap<String, DiscoveredProject>,
    runs: &mut Vec<DiscoveredRun>,
    warnings: &mut Vec<String>,
) {
    let Some(limactl) =
        executable_candidates("limactl", false).find_map(|path| trusted_executable(&path))
    else {
        return;
    };
    let instances = match list_running_lima_instances(&limactl) {
        Ok(instances) => instances,
        Err(error) => {
            warnings.push(format!("Lima discovery skipped: {error}"));
            return;
        }
    };
    for instance in instances {
        let mut command = Command::new(&limactl);
        command.args(["shell", &instance, "--", "sh", "-c", LIMA_DISCOVERY_SCRIPT]);
        let stdout = match cli_output(command, DISCOVERY_LIMA_PROBE_TIMEOUT) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => {
                warnings.push(format!("Lima guest `{instance}` probe failed: {error}"));
                continue;
            }
        };
        let parsed = parse_lima_probe_output(&stdout);
        let Some(guest_mars) = parsed.mars_bin else {
            continue;
        };
        let source_label = format!("Lima · {instance}");
        let location_label = format!("Lima ({instance})");
        for probed in parsed.repos {
            let catalog = match decode_json::<CliCatalog>(probed.runs_json.as_bytes()) {
                Ok(catalog) if catalog.schema_version == 1 => catalog,
                _ => continue,
            };
            let summaries = match project_runs(&catalog.repo, catalog.runs) {
                Ok(summaries) if !summaries.is_empty() => summaries,
                _ => continue,
            };
            let source = ScopeSource::Lima {
                limactl: limactl.clone(),
                instance: instance.clone(),
                guest_repo: probed.guest_repo.clone(),
                guest_mars: guest_mars.clone(),
            };
            let handle = match registry.register_source(source) {
                Ok(handle) => handle,
                Err(error) => {
                    warnings.push(format!(
                        "Lima guest `{instance}` repo `{}`: {error}",
                        probed.guest_repo
                    ));
                    continue;
                }
            };
            let project_id = format!("lima:{instance}:{}", probed.guest_repo);
            let project_name =
                resolve_project_name(&probed.guest_repo, probed.git_remote.as_deref());
            projects
                .entry(project_id.clone())
                .or_insert_with(|| DiscoveredProject {
                    project_id: project_id.clone(),
                    name: project_name.clone(),
                    location_label: location_label.clone(),
                    source_kind: "lima_guest".to_owned(),
                    path: probed.guest_repo.clone(),
                    watched: false,
                    run_count: 0,
                    active_count: 0,
                });
            for summary in summaries {
                runs.push(DiscoveredRun {
                    source_id: handle.source_id.clone(),
                    source_kind: "lima_guest".to_owned(),
                    source_label: source_label.clone(),
                    project_id: project_id.clone(),
                    project_name: project_name.clone(),
                    repo: summary.repo,
                    family: summary.fields.family,
                    run: summary.fields.run,
                    lifecycle: summary.fields.lifecycle,
                    final_report_exists: summary.fields.final_report_exists,
                    modified_unix_seconds: summary.fields.modified_unix_seconds,
                    event_count: summary.fields.event_count,
                    observed_coordination_depth: summary.fields.observed_coordination_depth,
                });
            }
        }
    }
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn dir_has_mars_runs(dir: &Path) -> bool {
    let mars_dir = dir.join(".mars");
    let Ok(families) = fs::read_dir(&mars_dir) else {
        return false;
    };
    for family in families.flatten() {
        let runs_dir = family.path().join("runs");
        if let Ok(mut entries) = fs::read_dir(&runs_dir) {
            if entries.next().is_some() {
                return true;
            }
        }
    }
    false
}

fn scan_local_mars_repos(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut visited = HashSet::new();
    let mut inspected = 0usize;
    let mut queue: Vec<(PathBuf, usize)> = Vec::new();

    for root in roots {
        if let Ok(meta) = fs::symlink_metadata(root) {
            if meta.file_type().is_dir() {
                queue.push((root.clone(), 0));
            }
        }
    }

    let mut cursor = 0usize;
    while cursor < queue.len() && inspected < MAX_LOCAL_SCAN_DIRS {
        let (dir, depth) = queue[cursor].clone();
        cursor += 1;
        let Ok(canonical) = fs::canonicalize(&dir) else {
            continue;
        };
        if !visited.insert(canonical.clone()) {
            continue;
        }
        inspected += 1;
        if depth > 0 && dir_has_mars_runs(&canonical) {
            found.push(canonical);
            continue;
        }
        if depth >= MAX_LOCAL_SCAN_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            if let Ok(file_type) = entry.file_type() {
                if file_type.is_dir() && !file_type.is_symlink() {
                    queue.push((entry.path(), depth + 1));
                }
            }
        }
    }

    found
}

fn discover_local_sources(
    registry: &ScopeSourceRegistry,
    projects: &mut HashMap<String, DiscoveredProject>,
    runs: &mut Vec<DiscoveredRun>,
    warnings: &mut Vec<String>,
) {
    let watched_list =
        match watched_projects_path().and_then(|path| list_watched_projects_at(&path)) {
            Ok(list) => list,
            Err(error) => {
                warnings.push(format!("Watched projects unavailable: {error}"));
                Vec::new()
            }
        };

    let mut watched_paths: HashSet<PathBuf> = HashSet::new();
    let mut candidate_repos: Vec<(PathBuf, Option<String>, bool)> = Vec::new();
    let mut seen_repos: HashSet<PathBuf> = HashSet::new();

    for watched in watched_list {
        let path = PathBuf::from(&watched.path);
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        watched_paths.insert(canonical.clone());
        if seen_repos.insert(canonical.clone()) {
            candidate_repos.push((canonical, Some(watched.name), true));
        }
    }

    if let Some(home) = user_home_dir() {
        let scan_roots = [
            home.join("repos"),
            home.join("Projects"),
            home.join("src"),
            home.join("home").join("repos"),
        ];
        for scanned in scan_local_mars_repos(&scan_roots) {
            if seen_repos.insert(scanned.clone()) {
                let is_watched = watched_paths.contains(&scanned);
                candidate_repos.push((scanned, None, is_watched));
            }
        }
    }

    let local_mars = executable_candidates("mars", true).find_map(|path| trusted_executable(&path));

    for (repo, saved_name, is_watched) in candidate_repos {
        let repo_str = repo.to_string_lossy().into_owned();
        let project_id = format!("local:{repo_str}");
        let project_name = saved_name.unwrap_or_else(|| resolve_local_project_name(&repo));

        let mut discovered_summaries = Vec::new();
        let mut registered_handle = None;

        if let Some(mars) = local_mars.as_ref().filter(|mars| !mars.starts_with(&repo)) {
            if repo.is_dir() {
                let mut command = Command::new(mars);
                command
                    .args(["scope", "runs", "--repo"])
                    .arg(&repo)
                    .arg("--json");
                if let Ok(bytes) = cli_output(command, DISCOVERY_CLI_TIMEOUT) {
                    if let Ok(catalog) = decode_json::<CliCatalog>(&bytes) {
                        if catalog.schema_version == 1 {
                            if let Ok(summaries) = project_runs(&catalog.repo, catalog.runs) {
                                if !summaries.is_empty() || is_watched {
                                    match registry.register_source(ScopeSource::Local {
                                        repo: repo.clone(),
                                        mars: mars.clone(),
                                    }) {
                                        Ok(handle) => {
                                            registered_handle = Some(handle);
                                            discovered_summaries = summaries;
                                        }
                                        Err(error) => warnings
                                            .push(format!("Local repo `{repo_str}`: {error}")),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if is_watched || !discovered_summaries.is_empty() {
            projects
                .entry(project_id.clone())
                .or_insert_with(|| DiscoveredProject {
                    project_id: project_id.clone(),
                    name: project_name.clone(),
                    location_label: "Local".to_owned(),
                    source_kind: "local_repo".to_owned(),
                    path: repo_str,
                    watched: is_watched,
                    run_count: 0,
                    active_count: 0,
                });
        }

        if let Some(handle) = registered_handle {
            for summary in discovered_summaries {
                runs.push(DiscoveredRun {
                    source_id: handle.source_id.clone(),
                    source_kind: "local_repo".to_owned(),
                    source_label: "Local".to_owned(),
                    project_id: project_id.clone(),
                    project_name: project_name.clone(),
                    repo: summary.repo,
                    family: summary.fields.family,
                    run: summary.fields.run,
                    lifecycle: summary.fields.lifecycle,
                    final_report_exists: summary.fields.final_report_exists,
                    modified_unix_seconds: summary.fields.modified_unix_seconds,
                    event_count: summary.fields.event_count,
                    observed_coordination_depth: summary.fields.observed_coordination_depth,
                });
            }
        }
    }
}

impl ScopeSourceRegistry {
    fn discover_runs(&self) -> DiscoveredRunsResponse {
        let mut projects = HashMap::new();
        let mut runs = Vec::new();
        let mut warnings = Vec::new();

        let default_http =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_SCOPE_HTTP_PORT);
        discover_http_source(self, default_http, &mut projects, &mut runs, &mut warnings);
        discover_lima_sources(self, &mut projects, &mut runs, &mut warnings);
        discover_local_sources(self, &mut projects, &mut runs, &mut warnings);

        finalize_discovery(projects, runs, warnings)
    }
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_discover_runs(
    state: tauri::State<'_, ScopeSourceRegistry>,
) -> Result<DiscoveredRunsResponse, String> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.discover_runs())
        .await
        .map_err(|_| "Scope discovery failed.".to_owned())
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_list_projects() -> Result<Vec<WatchedProject>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let path = watched_projects_path()?;
        list_watched_projects_at(&path)
    })
    .await
    .map_err(|_| "Could not load watched projects.".to_owned())?
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_add_project(repo_path: String) -> Result<WatchedProject, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = watched_projects_path()?;
        add_watched_project_at(&path, &repo_path)
    })
    .await
    .map_err(|_| "Could not add watched project.".to_owned())?
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn scope_remove_project(repo_path: String) -> Result<Vec<WatchedProject>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = watched_projects_path()?;
        remove_watched_project_at(&path, &repo_path)
    })
    .await
    .map_err(|_| "Could not remove watched project.".to_owned())?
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

    #[test]
    fn watched_projects_add_list_deduplicate_remove_and_enforce_limit() {
        let temp = tempfile::tempdir().unwrap();
        let store = temp.path().join("data").join(WATCHED_PROJECTS_FILE);
        assert!(list_watched_projects_at(&store).unwrap().is_empty());

        let repo_a = temp.path().join("Alpha-083f3c47e932");
        let repo_b = temp.path().join("Beta");
        fs::create_dir(&repo_a).unwrap();
        fs::create_dir(&repo_b).unwrap();

        let added_a = add_watched_project_at(&store, &repo_a.to_string_lossy()).unwrap();
        assert_eq!(added_a.name, "Alpha");
        assert_eq!(
            added_a.path,
            fs::canonicalize(&repo_a).unwrap().to_string_lossy()
        );

        // Adding the same path again deduplicates cleanly.
        let added_a_again = add_watched_project_at(&store, &repo_a.to_string_lossy()).unwrap();
        assert_eq!(added_a_again, added_a);
        assert_eq!(list_watched_projects_at(&store).unwrap().len(), 1);

        let added_b = add_watched_project_at(&store, &repo_b.to_string_lossy()).unwrap();
        assert_eq!(added_b.name, "Beta");
        assert_eq!(list_watched_projects_at(&store).unwrap().len(), 2);

        // Rejects relative and missing paths.
        assert!(add_watched_project_at(&store, "relative/path").is_err());
        assert!(add_watched_project_at(
            &store,
            &temp.path().join("does-not-exist").to_string_lossy()
        )
        .is_err());

        // Removing works even if the directory is deleted on disk.
        fs::remove_dir(&repo_b).unwrap();
        let remaining = remove_watched_project_at(&store, &added_b.path).unwrap();
        assert_eq!(remaining, vec![added_a.clone()]);

        // Enforces MAX_WATCHED_PROJECTS = 64.
        let full: Vec<WatchedProject> = (0..MAX_WATCHED_PROJECTS)
            .map(|index| WatchedProject {
                path: format!("/virtual/project-{index}"),
                name: format!("project-{index}"),
            })
            .collect();
        save_watched_projects_at(&store, &full).unwrap();
        let extra = temp.path().join("Extra");
        fs::create_dir(&extra).unwrap();
        assert!(add_watched_project_at(&store, &extra.to_string_lossy()).is_err());
    }

    #[test]
    fn project_name_extraction_handles_git_remotes_hashes_and_bridge_repos() {
        assert_eq!(
            resolve_project_name(
                "/home/user.guest/mars-bridge-sessions/sess-1/repo",
                Some("https://github.com/Meta-Develop/Multi-Agent_Runtime_System.git\n")
            ),
            "Multi-Agent_Runtime_System"
        );
        assert_eq!(
            resolve_project_name(
                "/home/user.guest/mars-bridge-sessions/sess-1/repo",
                Some("git@github.com:Meta-Develop/FooBar.git")
            ),
            "FooBar"
        );
        assert_eq!(
            resolve_project_name("/home/user.guest/mars-host-repos/Foo-083f3c47e932", None),
            "Foo"
        );
        assert_eq!(
            resolve_project_name(
                "/home/user.guest/mars-bridge-sessions/sess-abc123/repo",
                None
            ),
            "sess"
        );
        assert_eq!(
            resolve_project_name("/Users/example/repos/plain-project", None),
            "plain-project"
        );
    }

    #[test]
    fn finalize_discovery_deduplicates_sorts_active_first_and_summarizes_projects() {
        let mut projects = HashMap::new();
        projects.insert(
            "lima:mars-linux:/repo-a".to_owned(),
            DiscoveredProject {
                project_id: "lima:mars-linux:/repo-a".to_owned(),
                name: "RepoA".to_owned(),
                location_label: "Lima (mars-linux)".to_owned(),
                source_kind: "lima_guest".to_owned(),
                path: "/repo-a".to_owned(),
                watched: false,
                run_count: 0,
                active_count: 0,
            },
        );
        let mk_run = |run: &str, lifecycle: &str, modified: u64| DiscoveredRun {
            source_id: "scope-1".to_owned(),
            source_kind: "lima_guest".to_owned(),
            source_label: "Lima · mars-linux".to_owned(),
            project_id: "lima:mars-linux:/repo-a".to_owned(),
            project_name: "RepoA".to_owned(),
            repo: "RepoA".to_owned(),
            family: "o2".to_owned(),
            run: run.to_owned(),
            lifecycle: lifecycle.to_owned(),
            final_report_exists: lifecycle == "completed",
            modified_unix_seconds: modified,
            event_count: 10,
            observed_coordination_depth: 2,
        };
        let response = finalize_discovery(
            projects,
            vec![
                mk_run("run-done-new", "completed", 500),
                mk_run("run-active-old", "running", 100),
                mk_run("run-active-new", "awaiting_human", 300),
                // Duplicate with older timestamp should be dropped in favor of newer.
                mk_run("run-done-new", "completed", 400),
            ],
            Vec::new(),
        );
        let ordered: Vec<&str> = response.runs.iter().map(|run| run.run.as_str()).collect();
        assert_eq!(
            ordered,
            vec!["run-active-new", "run-active-old", "run-done-new"]
        );
        assert_eq!(response.runs[2].modified_unix_seconds, 500);
        assert_eq!(response.projects.len(), 1);
        assert_eq!(response.projects[0].run_count, 3);
        assert_eq!(response.projects[0].active_count, 2);
    }

    #[test]
    fn mock_loopback_http_discovery_registers_source_and_serves_topology() {
        let catalog = r#"{
            "projects": [
                {"id":"Multi-Agent_Runtime_System","path":"/home/guest/mars-host-repos/Multi-Agent_Runtime_System-083f3c47e932","runs":[
                    {"family":"o2","run":"run-done","lifecycle":"completed","final_report_exists":true,
                     "modified_unix_seconds":200,"event_count":9,"observed_coordination_depth":1},
                    {"family":"o2","run":"run-live","lifecycle":"running","final_report_exists":false,
                     "modified_unix_seconds":150,"event_count":4,"observed_coordination_depth":2}
                ]}
            ]
        }"#;
        let topology = r#"{"schema_version":1,"projection":"workbench",
            "key":{"repo":"Multi-Agent_Runtime_System","family":"o2","run":"run-live"},
            "nodes":[],"waves":[],"reviews":[],"coverage":{}}"#;
        let (address, worker) = http_fixture(vec![
            ("/api/projects".into(), response(catalog)),
            (
                "/api/runs/Multi-Agent_Runtime_System/o2/run-live/topology".into(),
                response(topology),
            ),
        ]);
        let registry = ScopeSourceRegistry::default();
        let mut projects = HashMap::new();
        let mut runs = Vec::new();
        let mut warnings = Vec::new();
        discover_http_source(&registry, address, &mut projects, &mut runs, &mut warnings);
        let discovered = finalize_discovery(projects, runs, warnings);
        assert!(discovered.warnings.is_empty());
        assert_eq!(discovered.projects.len(), 1);
        assert_eq!(discovered.projects[0].name, "Multi-Agent_Runtime_System");
        assert_eq!(discovered.projects[0].run_count, 2);
        assert_eq!(discovered.projects[0].active_count, 1);
        assert_eq!(discovered.runs.len(), 2);
        // Active run sorted first even though its timestamp is older.
        assert_eq!(discovered.runs[0].run, "run-live");
        assert_eq!(discovered.runs[0].source_kind, "scope_http");
        assert_eq!(discovered.runs[1].run, "run-done");

        // Registered source_id works immediately for topology retrieval.
        let source = registry.get(&discovered.runs[0].source_id).unwrap();
        let fetched = source
            .get_topology(
                &discovered.runs[0].repo,
                &discovered.runs[0].family,
                &discovered.runs[0].run,
            )
            .unwrap();
        assert_eq!(fetched["key"]["run"], "run-live");
        worker.join().unwrap();
    }

    #[test]
    fn parse_lima_probe_output_extracts_mars_bin_and_repos() {
        let output = "MARS=/usr/local/bin/mars\n\
REPO_START\t/home/user.guest/mars-host-repos/Foo-083f3c47e932\thttps://github.com/Meta-Develop/Foo.git\n\
{\"schema_version\":1,\"repo\":\"Foo\",\"runs\":[]}\n\
REPO_END\n";
        let parsed = parse_lima_probe_output(output);
        assert_eq!(parsed.mars_bin.as_deref(), Some("/usr/local/bin/mars"));
        assert_eq!(parsed.repos.len(), 1);
        assert_eq!(
            parsed.repos[0].guest_repo,
            "/home/user.guest/mars-host-repos/Foo-083f3c47e932"
        );
        assert_eq!(
            parsed.repos[0].git_remote.as_deref(),
            Some("https://github.com/Meta-Develop/Foo.git")
        );
        assert!(parsed.repos[0].runs_json.contains("\"schema_version\":1"));
    }
}
