mod normalize;
mod server;
mod topology;

pub use topology::Projection;
use topology::{RunTopologySnapshot, RunsResponse};

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::inbox::load_workspace_repositories;
use normalize::{
    CachedScope, NormalizedEvent, RepositoryTarget, StreamBatch, StreamCursor, StreamFilter,
};
use server::ScopeDataSource;

const CACHE_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeServeOptions {
    pub repositories: Vec<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub bind: String,
    pub include_task_previews: bool,
}

#[derive(Debug)]
struct ScanningDataSource {
    repositories: Vec<RepositoryTarget>,
    projection: Projection,
    state: Mutex<ScanningDataSourceState>,
}

#[derive(Debug)]
struct ScanningDataSourceState {
    cache: CachedScope,
    projects: Option<Value>,
    projects_dirty: bool,
    projects_refresh_after: Option<Instant>,
    refresh_after: Option<Instant>,
}

impl ScanningDataSource {
    fn new(repositories: Vec<RepositoryTarget>, projection: Projection) -> Self {
        Self {
            repositories: repositories.clone(),
            projection,
            state: Mutex::new(ScanningDataSourceState {
                cache: CachedScope::new(repositories),
                projects: None,
                projects_dirty: false,
                projects_refresh_after: None,
                refresh_after: None,
            }),
        }
    }

    fn state(&self) -> Result<MutexGuard<'_, ScanningDataSourceState>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("Scope cache lock is poisoned"))
    }
}

impl ScanningDataSourceState {
    fn refresh_if_due(&mut self) -> Result<bool> {
        if self
            .refresh_after
            .is_some_and(|refresh_after| Instant::now() < refresh_after)
        {
            return Ok(false);
        }
        let refresh = self
            .cache
            .refresh()
            .context("failed to refresh Scope repositories");
        if let Ok(changed) = &refresh {
            self.projects_dirty |= *changed;
        }
        self.refresh_after = Some(Instant::now() + CACHE_REFRESH_INTERVAL);
        refresh
    }
}

impl ScopeDataSource for ScanningDataSource {
    fn projects(&self) -> Result<Value> {
        let mut state = self.state()?;
        state.refresh_if_due()?;
        if state.projects_dirty
            || state
                .projects_refresh_after
                .is_none_or(|after| Instant::now() >= after)
        {
            // Lifecycle also depends on sidecars and process state that do not
            // invalidate the event cache.
            state.cache.refresh_lifecycles()?;
            let projects = serde_json::to_value(state.cache.snapshot()?)
                .context("failed to serialize Scope projects")?;
            state.projects = Some(projects);
            state.projects_dirty = false;
            state.projects_refresh_after = Some(Instant::now() + CACHE_REFRESH_INTERVAL);
        }
        state
            .projects
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Scope projects cache was not initialized"))
    }

    fn events(
        &self,
        repo_id: &str,
        family: &str,
        run_id: &str,
    ) -> Result<Option<Vec<NormalizedEvent>>> {
        let mut state = self.state()?;
        state.refresh_if_due()?;
        Ok(state
            .cache
            .snapshot()?
            .events_for_run(repo_id, family, run_id)
            .map(<[NormalizedEvent]>::to_vec))
    }

    fn topology(&self, repo: &str, family: &str, run: &str) -> Result<Option<RunTopologySnapshot>> {
        let Some(target) = self.repositories.iter().find(|target| target.id == repo) else {
            return Ok(None);
        };
        topology::topology(target, Some(family), run, self.projection, None)
    }

    fn stream_events(
        &self,
        filter: &StreamFilter,
        cursor: StreamCursor,
        limit: usize,
    ) -> Result<StreamBatch> {
        let mut state = self.state()?;
        state.refresh_if_due()?;
        Ok(state.cache.stream_events(filter, cursor, limit))
    }
}

pub fn serve(options: ScopeServeOptions) -> Result<()> {
    server::validate_loopback_bind(&options.bind)?;
    let repositories = resolve_repositories(&options)?;
    let projection = if options.include_task_previews {
        Projection::Local
    } else {
        Projection::Workbench
    };
    let source: Arc<dyn ScopeDataSource> =
        Arc::new(ScanningDataSource::new(repositories, projection));
    server::bind_and_serve(&options.bind, source)
}

pub(crate) fn runs(repo: &Path) -> Result<RunsResponse> {
    Ok(topology::list_runs(&explicit_repository(repo)?))
}

pub(crate) fn run_topology(
    repo: &Path,
    family: Option<&str>,
    run: &str,
    projection: Projection,
    max_nodes: Option<usize>,
) -> Result<RunTopologySnapshot> {
    topology::topology(
        &explicit_repository(repo)?,
        family,
        run,
        projection,
        max_nodes,
    )?
    .with_context(|| format!("Scope run '{run}' not found"))
}

fn explicit_repository(path: &Path) -> Result<RepositoryTarget> {
    let path = canonical_repository_path(path)?;
    let id = explicit_repository_id(&path);
    Ok(RepositoryTarget { id, path })
}

fn resolve_repositories(options: &ScopeServeOptions) -> Result<Vec<RepositoryTarget>> {
    let explicit_paths = if options.repositories.is_empty() && options.workspace.is_none() {
        vec![PathBuf::from(".")]
    } else {
        options.repositories.clone()
    };

    let mut targets = Vec::new();
    let mut ids = BTreeMap::new();
    let mut paths = BTreeMap::new();

    if let Some(workspace) = &options.workspace {
        for repository in load_workspace_repositories(workspace)? {
            if !repository.enabled {
                continue;
            }
            let path = canonical_repository_path(&repository.path)?;
            insert_repository_target(
                &mut targets,
                &mut ids,
                &mut paths,
                RepositoryTarget {
                    id: repository.id,
                    path,
                },
            )?;
        }
    }

    for path in explicit_paths {
        insert_repository_target(
            &mut targets,
            &mut ids,
            &mut paths,
            explicit_repository(&path)?,
        )?;
    }

    Ok(targets)
}

fn canonical_repository_path(path: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve Scope repository {}", path.display()))?;
    if !canonical.is_dir() {
        bail!("Scope repository {} is not a directory", path.display());
    }
    Ok(canonical)
}

fn explicit_repository_id(path: &Path) -> String {
    let candidate = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo");
    let mut id = String::new();
    let mut previous_separator = false;
    for character in candidate.chars() {
        let safe = if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
            character
        } else {
            '-'
        };
        if safe == '-' {
            if previous_separator {
                continue;
            }
            previous_separator = true;
        } else {
            previous_separator = false;
        }
        id.push(safe);
    }
    let id = id.trim_matches(|character| matches!(character, '.' | '_' | '-'));
    if id.is_empty() {
        "repo".to_string()
    } else {
        id.to_string()
    }
}

fn insert_repository_target(
    targets: &mut Vec<RepositoryTarget>,
    ids: &mut BTreeMap<String, usize>,
    paths: &mut BTreeMap<PathBuf, usize>,
    target: RepositoryTarget,
) -> Result<()> {
    if let Some(index) = paths.get(&target.path).copied() {
        let existing = &targets[index];
        if existing.id == target.id {
            return Ok(());
        }
        bail!(
            "Scope repository path {} has conflicting ids '{}' and '{}'",
            target.path.display(),
            existing.id,
            target.id
        );
    }

    let folded_id = target.id.to_ascii_lowercase();
    if let Some(index) = ids.get(&folded_id).copied() {
        let existing = &targets[index];
        bail!(
            "Scope repository id '{}' refers to both {} and {}",
            target.id,
            existing.path.display(),
            target.path.display()
        );
    }

    let index = targets.len();
    ids.insert(folded_id, index);
    paths.insert(target.path.clone(), index);
    targets.push(target);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
        time::Duration,
    };

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    fn options(repositories: Vec<PathBuf>, workspace: Option<PathBuf>) -> ScopeServeOptions {
        ScopeServeOptions {
            repositories,
            workspace,
            bind: "127.0.0.1:0".to_string(),
            include_task_previews: false,
        }
    }

    #[test]
    fn defaults_to_current_directory_only_without_other_sources() {
        let targets = resolve_repositories(&options(Vec::new(), None)).expect("default target");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].path, fs::canonicalize(".").expect("current dir"));
    }

    #[test]
    fn combines_explicit_and_enabled_workspace_repositories() {
        let temp = TempDir::new().expect("tempdir");
        let explicit = temp.path().join("explicit repo");
        let workspace_repo = temp.path().join("workspace-repo");
        let disabled = temp.path().join("disabled");
        fs::create_dir(&explicit).expect("explicit repo");
        fs::create_dir(&workspace_repo).expect("workspace repo");
        fs::create_dir(&disabled).expect("disabled repo");
        let workspace = temp.path().join("workspace.json");
        fs::write(
            &workspace,
            serde_json::to_vec(&json!({
                "repositories": [
                    {"id": "workspace-id", "path": "workspace-repo"},
                    {"id": "disabled-id", "path": "disabled", "enabled": false}
                ]
            }))
            .expect("workspace JSON"),
        )
        .expect("workspace config");

        let targets = resolve_repositories(&options(vec![explicit.clone()], Some(workspace)))
            .expect("resolve repositories");

        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].id, "workspace-id");
        assert_eq!(targets[0].path, fs::canonicalize(workspace_repo).unwrap());
        assert_eq!(targets[1].id, "explicit-repo");
        assert_eq!(targets[1].path, fs::canonicalize(explicit).unwrap());
    }

    #[test]
    fn workspace_only_does_not_inject_current_directory() {
        let temp = TempDir::new().expect("tempdir");
        let disabled = temp.path().join("disabled");
        fs::create_dir(&disabled).expect("disabled repo");
        let workspace = temp.path().join("workspace.json");
        fs::write(
            &workspace,
            serde_json::to_vec(&json!({
                "repositories": [
                    {"id": "disabled", "path": "disabled", "enabled": false}
                ]
            }))
            .expect("workspace JSON"),
        )
        .expect("workspace config");

        let targets =
            resolve_repositories(&options(Vec::new(), Some(workspace))).expect("workspace");
        assert!(targets.is_empty());
    }

    #[test]
    fn rejects_id_collisions_and_path_aliases() {
        let temp = TempDir::new().expect("tempdir");
        let first = temp.path().join("same");
        let second_parent = temp.path().join("other");
        let second = second_parent.join("same");
        fs::create_dir(&first).expect("first repo");
        fs::create_dir_all(&second).expect("second repo");
        assert!(resolve_repositories(&options(vec![first, second], None)).is_err());

        let repo = temp.path().join("aliased");
        fs::create_dir(&repo).expect("aliased repo");
        let workspace = temp.path().join("workspace.json");
        fs::write(
            &workspace,
            serde_json::to_vec(&json!({
                "repositories": [{"id": "workspace-id", "path": "aliased"}]
            }))
            .expect("workspace JSON"),
        )
        .expect("workspace config");
        assert!(resolve_repositories(&options(vec![repo], Some(workspace))).is_err());
    }

    #[test]
    fn deduplicates_repeated_explicit_canonical_paths() {
        let temp = TempDir::new().expect("tempdir");
        let repo = temp.path().join("repeated");
        fs::create_dir(&repo).expect("repeated repo");

        let targets = resolve_repositories(&options(vec![repo.clone(), repo], None))
            .expect("deduplicate explicit repository");

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "repeated");
    }

    #[test]
    fn coalesces_cache_validation_within_the_refresh_interval() {
        let temp = TempDir::new().expect("tempdir");
        let repo = temp.path().join("fixture-repo");
        let journal = repo.join(".mars/o2/runs/run-1/events/orchestration.jsonl");
        fs::create_dir_all(journal.parent().expect("journal parent"))
            .expect("fixture event directory");
        let first_event = concat!(
            r#"{"ts":"2026-07-20T12:00:00Z","repo":"fixture-repo","run":"run-1","node":"worker-1","parent":null,"role":"worker","kind":"status","payload":{}}"#,
            "\n"
        );
        let second_event = concat!(
            r#"{"ts":"2026-07-20T12:00:01Z","repo":"fixture-repo","run":"run-1","node":"worker-2","parent":null,"role":"worker","kind":"status","payload":{}}"#,
            "\n"
        );
        fs::write(&journal, first_event).expect("fixture journal");

        let targets = resolve_repositories(&options(vec![repo], None)).expect("fixture target");
        let source = ScanningDataSource::new(targets, Projection::Workbench);
        let mut state = source.state().expect("source state");
        assert!(state.refresh_if_due().expect("initial refresh"));

        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&journal)
            .expect("append journal");
        file.write_all(second_event.as_bytes())
            .expect("append event");
        drop(file);

        assert!(!state.refresh_if_due().expect("coalesced refresh"));
        assert_eq!(
            state
                .cache
                .snapshot()
                .expect("cached snapshot")
                .events_for_run("fixture-repo", "o2", "run-1")
                .expect("cached run")
                .len(),
            1
        );

        state.refresh_after = None;
        assert!(state.refresh_if_due().expect("due refresh"));
        assert_eq!(
            state
                .cache
                .snapshot()
                .expect("refreshed snapshot")
                .events_for_run("fixture-repo", "o2", "run-1")
                .expect("refreshed run")
                .len(),
            2
        );
    }

    #[test]
    fn projects_refresh_tracks_event_invalidation_and_sidecar_lifecycle() {
        let temp = TempDir::new().expect("tempdir");
        let repo = temp.path().join("fixture-repo");
        let first_journal = repo.join(".mars/o2/runs/run-1/events/orchestration.jsonl");
        fs::create_dir_all(first_journal.parent().expect("first journal parent"))
            .expect("first fixture event directory");
        fs::write(
            &first_journal,
            concat!(
                r#"{"ts":"2026-07-20T12:00:00Z","repo":"fixture-repo","run":"run-1","node":"worker-1","parent":null,"role":"worker","kind":"status","payload":{}}"#,
                "\n"
            ),
        )
        .expect("first fixture journal");

        let targets =
            resolve_repositories(&options(vec![repo.clone()], None)).expect("fixture target");
        let source = ScanningDataSource::new(targets, Projection::Workbench);
        let initial_projects = source.projects().expect("initial projects");
        assert_eq!(
            initial_projects["projects"][0]["runs"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );

        let second_journal = repo.join(".mars/o2/runs/run-2/events/orchestration.jsonl");
        fs::create_dir_all(second_journal.parent().expect("second journal parent"))
            .expect("second fixture event directory");
        fs::write(
            &second_journal,
            concat!(
                r#"{"ts":"2026-07-20T12:00:01Z","repo":"fixture-repo","run":"run-2","node":"worker-2","parent":null,"role":"worker","kind":"status","payload":{}}"#,
                "\n"
            ),
        )
        .expect("second fixture journal");

        source.state().expect("source state").refresh_after = None;
        let events = source
            .events("fixture-repo", "o2", "run-2")
            .expect("refreshed events")
            .expect("new run events");
        assert_eq!(events.len(), 1);

        let refreshed_projects = source.projects().expect("refreshed projects");
        assert_eq!(
            refreshed_projects["projects"][0]["runs"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        let pause = first_journal
            .parent()
            .and_then(Path::parent)
            .expect("run directory")
            .join("pause");
        fs::create_dir(&pause).expect("pause directory");
        fs::write(
            pause.join("awaiting-human-state-r0.json"),
            r#"{"run_id":"run-1"}"#,
        )
        .expect("pause sidecar");
        source.state().expect("source state").projects_refresh_after = None;
        let projects = source.projects().expect("projects after sidecar change");
        let http_run = projects["projects"][0]["runs"]
            .as_array()
            .and_then(|runs| runs.iter().find(|run| run["run"] == "run-1"))
            .expect("HTTP run");
        let cli_runs = serde_json::to_value(runs(&repo).expect("CLI runs")).expect("CLI runs JSON");
        let cli_run = cli_runs["runs"]
            .as_array()
            .and_then(|runs| runs.iter().find(|run| run["run"] == "run-1"))
            .expect("CLI run");
        assert_eq!(http_run["lifecycle"], "awaiting_human");
        assert_eq!(http_run["lifecycle"], cli_run["lifecycle"]);
    }

    #[test]
    fn serves_project_summaries_and_run_events_from_a_fixture_repository() {
        let temp = TempDir::new().expect("tempdir");
        let repo = temp.path().join("fixture-repo");
        let events_dir = repo
            .join(".mars")
            .join("o2")
            .join("runs")
            .join("run-1")
            .join("events");
        fs::create_dir_all(&events_dir).expect("fixture event directory");
        fs::write(
            events_dir.join("orchestration.jsonl"),
            concat!(
                r#"{"ts":"2026-07-20T12:00:00Z","repo":"journal-repo","run":"journal-run","node":"worker-1","parent":"o1-1","role":"worker","kind":"spawn","payload":{"task":"fixture"}}"#,
                "\n"
            ),
        )
        .expect("fixture event journal");

        let scope_options = options(vec![repo], None);
        let targets = resolve_repositories(&scope_options).expect("fixture target");
        let source: Arc<dyn ScopeDataSource> =
            Arc::new(ScanningDataSource::new(targets, Projection::Workbench));
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let address = listener.local_addr().expect("listener address");
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let server =
            thread::spawn(move || server::serve_listener(listener, source, server_shutdown));

        let projects_response = http_get(address, "/api/projects");
        assert!(projects_response.starts_with("HTTP/1.1 200"));
        let projects: Value =
            serde_json::from_str(http_body(&projects_response)).expect("projects response JSON");
        let project = &projects["projects"][0];
        assert_eq!(project["id"], "fixture-repo");
        assert_eq!(project["runs"][0]["family"], "o2");
        assert_eq!(project["runs"][0]["run"], "run-1");
        assert_eq!(project["runs"][0]["lifecycle"], "running");
        assert_eq!(project["runs"][0]["final_report_exists"], false);
        assert_eq!(project["runs"][0]["observed_coordination_depth"], 2);
        assert!(project["runs"][0].get("events").is_none());

        let events_response = http_get(address, "/api/runs/fixture-repo/o2/run-1/events");
        assert!(events_response.starts_with("HTTP/1.1 200"));
        let events: Value =
            serde_json::from_str(http_body(&events_response)).expect("events response JSON");
        let events = events.as_array().expect("events array");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["family"], "o2");
        assert_eq!(events[0]["repo"], "fixture-repo");
        assert_eq!(events[0]["run"], "run-1");
        assert_eq!(events[0]["node"], "worker-1");
        assert_eq!(events[0]["kind"], "spawn");
        assert_eq!(events[0]["payload"]["task"], "fixture");

        let mut event_stream = TcpStream::connect(address).expect("connect to fixture SSE");
        event_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set SSE read timeout");
        event_stream
            .write_all(b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write SSE request");
        let mut stream_response = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !has_complete_sse_event(&stream_response) {
            let count = match event_stream.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result.expect("read SSE response"),
            };
            if count == 0 {
                break;
            }
            stream_response.extend_from_slice(&buffer[..count]);
        }
        let stream_response = String::from_utf8(stream_response).expect("SSE response UTF-8");
        assert!(stream_response.starts_with("HTTP/1.1 200"));
        assert!(stream_response.contains("Content-Type: text/event-stream"));
        let data = stream_response
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .expect("SSE data line");
        let event: Value = serde_json::from_str(data).expect("SSE event JSON");
        assert_eq!(event["family"], "o2");
        assert_eq!(event["repo"], "fixture-repo");
        assert_eq!(event["node"], "worker-1");

        shutdown.store(true, Ordering::Release);
        wake_server(address);
        let mut remainder = Vec::new();
        event_stream
            .read_to_end(&mut remainder)
            .expect("close fixture SSE stream");
        server
            .join()
            .expect("join fixture server")
            .expect("serve fixture repository");
    }

    #[test]
    fn serves_redacted_topology_and_streams_sidecars_without_advancing_event_cursor() {
        let temp = TempDir::new().expect("tempdir");
        let repo = temp.path().join("topology-fixture");
        let run = repo.join(".mars/o2/runs/run-1");
        let journal = run.join("events/orchestration.jsonl");
        let plan = run.join("assignments/supervisor-plan.json");
        for file in [&journal, &plan] {
            fs::create_dir_all(file.parent().expect("fixture directory"))
                .expect("create directory");
        }
        let first_event = json!({"ts":"2026-12-29T12:00:00Z","repo":"topology-fixture",
            "run":"run-1","node":"run-1","parent":null,"role":"supervisor","kind":"spawn","payload":{}});
        fs::write(&journal, format!("{first_event}\n")).expect("journal");
        fs::write(&plan, r#"{"task":"private fixture task","assignments":[]}"#).expect("plan");

        let targets = resolve_repositories(&options(vec![repo], None)).expect("target");
        let local = ScanningDataSource::new(targets.clone(), Projection::Local);
        let local_topology = local
            .topology("topology-fixture", "o2", "run-1")
            .expect("local")
            .expect("snapshot");
        assert_eq!(
            serde_json::to_value(local_topology).expect("JSON")["root_task_summary"],
            "private fixture task"
        );
        let source: Arc<dyn ScopeDataSource> =
            Arc::new(ScanningDataSource::new(targets, Projection::Workbench));
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
        let address = listener.local_addr().expect("listener address");
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let server =
            thread::spawn(move || server::serve_listener(listener, source, server_shutdown));

        let response = http_get(address, "/api/runs/topology-fixture/o2/run-1/topology");
        assert!(response.starts_with("HTTP/1.1 200"));
        let topology: Value = serde_json::from_str(http_body(&response)).expect("topology JSON");
        assert_eq!(topology["projection"], "workbench");
        assert!(topology["root_task_summary"].is_null());
        assert!(
            http_get(address, "/api/runs/topology-fixture/o2/missing/topology")
                .starts_with("HTTP/1.1 404")
        );
        assert!(
            http_get(address, "/api/stream?repo=topology-fixture&topology=1")
                .starts_with("HTTP/1.1 400")
        );

        let mut stream = TcpStream::connect(address).expect("connect SSE");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("SSE timeout");
        stream.write_all(b"GET /api/stream?repo=topology-fixture&family=o2&run=run-1&topology=1&since=0 HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: 1\r\n\r\n").expect("SSE request");
        let mut stream = BufReader::new(stream);
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).expect("SSE header"), 0);
            if line == "\r\n" {
                break;
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let (initial_header, initial) = read_sse_frame(&mut stream, deadline);
        assert_eq!(initial_header, ["event: topology"]);
        assert_eq!(initial["revision"], topology["revision"]);

        // Native sidecars are atomically published. Exercise the replacement
        // while the existing orchestration journal remains untouched.
        let update_plan = plan.with_extension("tmp");
        fs::write(
            &update_plan,
            r#"{"task":"private fixture task","assignments":[{"id":"worker","role":"worker"}]}"#,
        )
        .expect("write replacement sidecar");
        fs::rename(update_plan, plan).expect("publish replacement sidecar");
        let (update_header, update) = read_sse_frame(&mut stream, deadline);
        assert_eq!(update_header, ["event: topology"]);
        assert_ne!(update["revision"], initial["revision"]);
        assert_eq!(update["nodes"][1]["id"], "worker");

        let second_event = json!({"ts":"2026-12-29T12:00:01Z","repo":"topology-fixture",
            "run":"run-1","node":"worker","parent":"run-1","role":"worker","kind":"spawn","payload":{}});
        writeln!(
            fs::OpenOptions::new()
                .append(true)
                .open(&journal)
                .expect("open journal"),
            "{second_event}"
        )
        .expect("append event");
        // An append can land between the two polls. Find both the
        // sequenced event and the topology containing the new worker status.
        let mut received_event = false;
        let mut received_topology = false;
        while !received_event || !received_topology {
            let (header, value) = read_sse_frame(&mut stream, deadline);
            if header == ["event: topology"] {
                if value["nodes"][1]["status"] == "running" {
                    assert_ne!(value["revision"], update["revision"]);
                    received_topology = true;
                }
            } else {
                assert_eq!(header, ["id: 2"]);
                assert_eq!(value["node"], "worker");
                assert!(!received_event, "numeric event was sent twice");
                received_event = true;
            }
        }

        shutdown.store(true, Ordering::Release);
        wake_server(address);
        drop(stream);
        server
            .join()
            .expect("join HTTP server")
            .expect("serve topology");
    }

    fn read_sse_frame(stream: &mut impl BufRead, deadline: Instant) -> (Vec<String>, Value) {
        let mut headers = Vec::new();
        let mut data = None;
        loop {
            assert!(
                Instant::now() < deadline,
                "SSE frames exceeded the test deadline"
            );
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).expect("SSE frame line"), 0);
            let line = line.trim_end();
            if line.is_empty() {
                if let Some(data) = data {
                    return (headers, data);
                }
                headers.clear();
            } else if let Some(payload) = line.strip_prefix("data: ") {
                data = Some(serde_json::from_str(payload).expect("SSE JSON"));
            } else if !line.starts_with(':') {
                headers.push(line.to_owned());
            }
        }
    }

    fn http_get(address: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(address).expect("connect to fixture server");
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .expect("write fixture HTTP request");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .expect("read fixture HTTP response");
        response
    }

    fn http_body(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .expect("HTTP response body")
    }

    fn has_complete_sse_event(response: &[u8]) -> bool {
        response
            .windows(6)
            .position(|window| window == b"data: ")
            .is_some_and(|start| {
                response[start + 6..]
                    .windows(2)
                    .any(|window| window == b"\n\n")
            })
    }

    fn wake_server(address: SocketAddr) {
        if let Ok(mut stream) = TcpStream::connect(address) {
            let _ =
                stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        }
    }
}
