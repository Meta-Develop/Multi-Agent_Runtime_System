mod input;
mod observations;
mod usage;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;

use crate::{
    artifacts::state_auth::sha256_hex, live_claim::parse_timestamp_seconds,
    orchestration_event::normalize_orchestration_node_id,
};

use super::normalize::{self, RepositoryTarget};
use input::{directory_names, run_directory, Source};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Projection {
    Local,
    Workbench,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    #[default]
    Unknown,
    Planned,
    Admitted,
    Running,
    Retrying,
    Parked,
    AwaitingHuman,
    Succeeded,
    Failed,
    Rejected,
    Cancelled,
    Stale,
}

impl Status {
    fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "unknown" | "uncertain" => Self::Unknown,
            "planned" | "pending" | "queued" | "provisional" => Self::Planned,
            "admitted" | "claimed" => Self::Admitted,
            "running"
            | "active"
            | "started"
            | "dispatched"
            | "resumed"
            | "awaiting_human_resumed"
            | "awaiting_human_resolved" => Self::Running,
            "retry" | "retrying" | "corrective_retry" => Self::Retrying,
            "parked" => Self::Parked,
            "awaiting_human" | "paused" | "resumable" => Self::AwaitingHuman,
            "succeeded" | "accepted" | "completed" | "success" => Self::Succeeded,
            "failed" | "error" | "timed_out" | "timeout" => Self::Failed,
            "rejected" | "denied" => Self::Rejected,
            "cancelled" | "canceled" | "aborted" => Self::Cancelled,
            "stale" | "interrupted" => Self::Stale,
            _ => return None,
        })
    }

    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Rejected | Self::Cancelled
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Root,
    O2,
    O1,
    Worker,
    Researcher,
    Auditor,
    Gate,
    #[default]
    Unknown,
}

impl Role {
    fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "root" => Self::Root,
            "o2" | "supervisor" => Self::O2,
            "o1" | "orchestrator" | "child_orchestrator" | "delegating_coordinator" => Self::O1,
            "worker" | "non_delegating_terminal_worker" => Self::Worker,
            "researcher" | "read_only_researcher" => Self::Researcher,
            "auditor" | "read_only_review_auditor" => Self::Auditor,
            "gate" | "gate_classifier" => Self::Gate,
            _ => return None,
        })
    }

    fn coordinator(self) -> bool {
        matches!(self, Self::Root | Self::O2 | Self::O1)
    }

    fn model_key(self) -> &'static str {
        match self {
            Self::Root | Self::O2 => "supervisor",
            Self::O1 => "child_orchestrator",
            Self::Worker => "worker",
            Self::Researcher => "researcher",
            Self::Auditor => "auditor",
            Self::Gate => "gate_classifier",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Provenance {
    #[default]
    Unknown,
    Configured,
    Selected,
    LaunchRequested,
    Observed,
}

#[derive(Debug, Default, Serialize)]
struct SelectionProvenance {
    runtime: Provenance,
    model: Provenance,
    reasoning_effort: Provenance,
    service_tier: Provenance,
}

#[derive(Debug, Default, Serialize)]
struct Selection {
    runtime: Option<String>,
    model: Option<String>,
    reasoning_effort: Option<String>,
    service_tier: Option<String>,
    account_id: Option<String>,
    provenance: SelectionProvenance,
}

impl Selection {
    fn retain_workbench_labels(&mut self) {
        for (label, provenance) in [
            (&mut self.runtime, &mut self.provenance.runtime),
            (&mut self.model, &mut self.provenance.model),
            (
                &mut self.reasoning_effort,
                &mut self.provenance.reasoning_effort,
            ),
            (&mut self.service_tier, &mut self.provenance.service_tier),
        ] {
            if label
                .as_deref()
                .is_some_and(|value| !workbench_label(value))
            {
                *label = None;
                *provenance = Provenance::Unknown;
            }
        }
        if self
            .account_id
            .as_deref()
            .is_some_and(|value| !workbench_label(value))
        {
            self.account_id = None;
        }
    }

    fn merge(&mut self, value: &Value, source: Provenance) {
        for (target, provenance, keys) in [
            (
                &mut self.runtime,
                &mut self.provenance.runtime,
                &["runtime", "backend"][..],
            ),
            (
                &mut self.model,
                &mut self.provenance.model,
                &["model", "requested_model"],
            ),
            (
                &mut self.reasoning_effort,
                &mut self.provenance.reasoning_effort,
                &["reasoning_effort", "effort", "requested_effort"],
            ),
            (
                &mut self.service_tier,
                &mut self.provenance.service_tier,
                &["service_tier"],
            ),
        ] {
            if source >= *provenance {
                if let Some(label) = field(value, keys).filter(|label| valid_label(label)) {
                    *target = Some(label.to_owned());
                    *provenance = source;
                }
            }
        }
        if let Some(account) = field(value, &["account_id"]).filter(|label| valid_label(label)) {
            self.account_id = Some(account.to_owned());
        }
        if source == Provenance::LaunchRequested {
            if let Some(model) =
                field(value, &["resolved_model"]).filter(|label| valid_label(label))
            {
                self.model = Some(model.to_owned());
                self.provenance.model = Provenance::Observed;
            }
            if let Some(effort) =
                field(value, &["resolved_effort"]).filter(|label| valid_label(label))
            {
                self.reasoning_effort = Some(effort.to_owned());
                self.provenance.reasoning_effort = Provenance::Observed;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Completeness {
    #[default]
    Unknown,
    Partial,
    Complete,
}

#[derive(Debug, Default, Serialize)]
struct Usage {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cached_input_tokens: Option<u64>,
    charged_tokens: Option<u64>,
    cost_usd: Option<f64>,
    completeness: Completeness,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    Approve,
    RequestChanges,
    Reject,
    Inconclusive,
    Blocked,
}

#[derive(Debug, Default, Serialize)]
struct Node {
    id: String,
    assignment_id: Option<String>,
    parent_id: Option<String>,
    role: Role,
    depth: u32,
    wave: u32,
    attempt: u64,
    status: Status,
    task_summary: Option<String>,
    assigned_paths: Option<Vec<String>>,
    selection: Selection,
    started_at: Option<String>,
    finished_at: Option<String>,
    last_seen_at: Option<String>,
    elapsed_ms: Option<u64>,
    pid_alive: Option<bool>,
    usage: Usage,
    review_verdict: Option<Verdict>,
    preclaim_disposition: Option<String>,
    error_summary: Option<String>,
    orphan: bool,
    #[serde(skip)]
    observed: bool,
    #[serde(skip)]
    status_at: Option<String>,
    #[serde(skip)]
    configured: Value,
}

impl Node {
    fn advance_attempt(&mut self, attempt: Option<u64>) -> bool {
        let attempt = attempt.unwrap_or(self.attempt);
        if attempt < self.attempt {
            return false;
        }
        if attempt > self.attempt {
            self.attempt = attempt;
            self.selection = Selection::default();
            for config in array(&self.configured) {
                self.selection.merge(config, Provenance::Configured);
            }
            self.status = Status::Retrying;
            self.status_at = None;
            self.started_at = None;
            self.finished_at = None;
            self.error_summary = None;
            self.review_verdict = None;
        }
        true
    }

    fn set_status(&mut self, status: Status, at: Option<String>) {
        if self.status.terminal() && !status.terminal() && status != Status::Retrying {
            return;
        }
        if at
            .as_ref()
            .zip(self.status_at.as_ref())
            .is_some_and(|(new, old)| new < old)
        {
            return;
        }
        if status.terminal() {
            self.finished_at = at.clone().or_else(|| self.finished_at.take());
        }
        if at.is_some() {
            self.status_at = at;
        }
        self.status = status;
    }

    fn mark_seen(&mut self, at: Option<String>) {
        self.observed = true;
        if at > self.last_seen_at {
            self.last_seen_at = at;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum WaveStatus {
    Provisional,
    Admitted,
    Finalized,
}

#[derive(Debug, Serialize)]
struct Wave {
    revision: u32,
    status: WaveStatus,
    node_ids: BTreeSet<String>,
    trigger_proposal_ids: BTreeSet<String>,
    dependency_edges: BTreeSet<Dependency>,
    rationale_summary: Option<String>,
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
struct Dependency {
    from: String,
    to: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    Observed,
    Authenticated,
}

#[derive(Debug, Serialize)]
struct Review {
    reviewer_node_id: String,
    subject_node_id: String,
    execution_status: Status,
    outcome: Option<Verdict>,
    evidence: Evidence,
}

#[derive(Debug, Default, Serialize)]
struct Coverage {
    truncated: bool,
    omitted_nodes: usize,
    omitted_waves: usize,
    omitted_reviews: usize,
    unavailable_sources: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
struct Key {
    repo: String,
    family: String,
    run: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct RunTopologySnapshot {
    schema_version: u32,
    projection: Projection,
    key: Key,
    pub(crate) revision: String,
    observed_at: String,
    lifecycle: Status,
    observed_coordination_depth: u32,
    root_task_summary: Option<String>,
    nodes: Vec<Node>,
    waves: Vec<Wave>,
    reviews: Vec<Review>,
    coverage: Coverage,
}

#[derive(Debug, Serialize)]
pub(crate) struct RunsResponse {
    schema_version: u32,
    repo: String,
    repo_path: PathBuf,
    runs: Vec<RunListing>,
}

#[derive(Debug, Serialize)]
struct RunListing {
    #[serde(flatten)]
    key: Key,
    lifecycle: Status,
    final_report_exists: bool,
    modified_unix_seconds: u64,
    event_count: usize,
    observed_coordination_depth: u32,
}

pub(super) fn list_runs(repo: &RepositoryTarget) -> RunsResponse {
    let mut runs = Vec::new();
    for (family, directory) in normalize::RUN_FAMILIES {
        let relative = PathBuf::from(".mars").join(directory).join("runs");
        for run in directory_names(&repo.path, &relative).unwrap_or_default() {
            let Some(path) = run_directory(&repo.path, directory, &run) else {
                continue;
            };
            let mut graph = observe_run(repo, family, &run, &path, Projection::Workbench);
            let lifecycle = graph.lifecycle();
            let event_count = graph.event_count;
            let observed_coordination_depth = graph.hierarchy();
            let modified = fs::symlink_metadata(&path).and_then(|metadata| metadata.modified());
            runs.push(RunListing {
                key: Key {
                    repo: repo.id.clone(),
                    family: family.to_owned(),
                    run,
                },
                lifecycle,
                final_report_exists: normalize::final_report_exists(family, &path).unwrap_or(false),
                modified_unix_seconds: modified.map(normalize::unix_seconds).unwrap_or_default(),
                event_count,
                observed_coordination_depth,
            });
            if runs.len() == normalize::MAX_RUNS_PER_REPOSITORY {
                break;
            }
        }
        if runs.len() == normalize::MAX_RUNS_PER_REPOSITORY {
            break;
        }
    }
    runs.sort_unstable_by(|left, right| {
        right
            .modified_unix_seconds
            .cmp(&left.modified_unix_seconds)
            .then_with(|| left.key.family.cmp(&right.key.family))
            .then_with(|| right.key.run.cmp(&left.key.run))
    });
    RunsResponse {
        schema_version: 1,
        repo: repo.id.clone(),
        repo_path: repo.path.clone(),
        runs,
    }
}

pub(super) fn topology(
    repo: &RepositoryTarget,
    family: Option<&str>,
    run: &str,
    projection: Projection,
    max_nodes: Option<usize>,
) -> Result<Option<RunTopologySnapshot>> {
    if !valid_id(run) {
        bail!("invalid Scope run id");
    }
    let mut candidates = normalize::RUN_FAMILIES
        .iter()
        .filter(|(name, _)| family.is_none_or(|selected| selected == *name))
        .filter_map(|(name, directory)| Some((*name, run_directory(&repo.path, directory, run)?)));
    let Some((family, path)) = candidates.next() else {
        return Ok(None);
    };
    if family != "o2" && candidates.next().is_some() {
        bail!("Scope run '{run}' matches multiple families; specify --family");
    }
    observe_run(repo, family, run, &path, projection)
        .finish(repo, max_nodes)
        .map(Some)
}

pub(super) fn run_lifecycle(
    repo: &RepositoryTarget,
    family: &str,
    run: &str,
    path: &Path,
) -> Status {
    observe_run(repo, family, run, path, Projection::Workbench).lifecycle()
}

fn observe_run<'a>(
    repo: &'a RepositoryTarget,
    family: &'a str,
    run: &'a str,
    path: &Path,
    projection: Projection,
) -> Graph<'a> {
    // Re-read each bounded source independently on every observation. Legacy
    // event cache hits and numeric cursors cannot hide a sidecar-only change.
    let mut graph = Graph::new(run, family, projection, &repo.path);
    let mut journal = Source::new(&repo.path, path);
    let events = journal.journal("events/orchestration.jsonl");
    graph.resolve_root(&events);
    graph.node(&graph.root.clone());
    let plan_missing = graph.read_plan(path);
    graph.read_revisions(path);
    graph.read_preclaim(path);
    graph.read_selections(path);
    let journal_missing = journal.missing();
    journal.finish(&mut graph.coverage, "orchestration_journal");
    for event in events {
        graph.event(&event, None);
    }
    if journal_missing && plan_missing {
        graph.read_fallback_events(repo, path);
    }
    graph.read_budget(path);
    graph.read_telemetry(path);
    graph.read_heartbeat(path);
    graph.read_registry(repo);
    graph.read_pause(path);
    graph.read_reports(repo, path);
    graph
}

struct Graph<'a> {
    run: &'a str,
    repo_path: &'a Path,
    family: &'a str,
    projection: Projection,
    root: String,
    role_defaults: Value,
    nodes: BTreeMap<String, Node>,
    usage: BTreeMap<String, usage::UsageTotals>,
    waves: BTreeMap<u32, Wave>,
    reviews: BTreeMap<(String, String), Review>,
    explicit_parents: BTreeMap<String, Option<String>>,
    gate_owners: BTreeMap<String, String>,
    observed_roles: BTreeMap<String, Role>,
    coverage: Coverage,
    event_count: usize,
    pause_transition: Option<(u32, bool)>,
    registry_live_at: Option<u64>,
    finalized: bool,
}

impl<'a> Graph<'a> {
    fn new(run: &'a str, family: &'a str, projection: Projection, repo_path: &'a Path) -> Self {
        Self {
            run,
            repo_path,
            family,
            projection,
            root: if family == "o2" { "o2" } else { run }.to_owned(),
            role_defaults: Value::Null,
            nodes: BTreeMap::new(),
            usage: BTreeMap::new(),
            waves: BTreeMap::new(),
            reviews: BTreeMap::new(),
            explicit_parents: BTreeMap::new(),
            gate_owners: BTreeMap::new(),
            observed_roles: BTreeMap::new(),
            coverage: Coverage::default(),
            event_count: 0,
            pause_transition: None,
            registry_live_at: None,
            finalized: false,
        }
    }

    fn id(&self, raw: &str) -> Option<String> {
        valid_id(raw).then(|| {
            if self.family == "o2" && self.root == "o2" && (raw == self.run || raw == "supervisor")
            {
                self.root.clone()
            } else {
                raw.to_owned()
            }
        })
    }

    fn node(&mut self, id: &str) -> Option<&mut Node> {
        if !self.nodes.contains_key(id) && self.nodes.len() >= normalize::MAX_JOURNAL_RECORDS {
            self.coverage.truncated = true;
            return None;
        }
        let root = id == self.root;
        Some(self.nodes.entry(id.to_owned()).or_insert_with(|| Node {
            id: id.to_owned(),
            assignment_id: (!root).then(|| id.to_owned()),
            attempt: 1,
            role: if root && self.family == "o2" {
                Role::O2
            } else if root {
                Role::Root
            } else {
                Role::Unknown
            },
            ..Node::default()
        }))
    }

    fn summary(&self, text: Option<&str>) -> Option<String> {
        (self.projection == Projection::Local)
            .then(|| clean_summary(text?))
            .flatten()
    }

    fn wave(&mut self, revision: u32, status: WaveStatus) -> &mut Wave {
        let wave = self.waves.entry(revision).or_insert_with(|| Wave {
            revision,
            status,
            node_ids: BTreeSet::new(),
            trigger_proposal_ids: BTreeSet::new(),
            dependency_edges: BTreeSet::new(),
            rationale_summary: None,
        });
        wave.status = wave.status.max(status);
        wave
    }

    fn hierarchy(&mut self) -> u32 {
        for (id, node) in &mut self.nodes {
            if id != &self.root {
                if let Some(parent) = self.explicit_parents.get(id) {
                    node.parent_id.clone_from(parent);
                }
            }
        }
        for (id, role) in &self.observed_roles {
            if let Some(node) = self.nodes.get_mut(id) {
                node.role = *role;
            }
        }
        let ids: BTreeSet<_> = self.nodes.keys().cloned().collect();
        for node in self.nodes.values_mut() {
            if node.parent_id.as_ref().is_some_and(|id| !ids.contains(id)) {
                node.parent_id = None;
                node.orphan = true;
            } else if node.parent_id.is_none() && node.id != self.root && node.role != Role::Root {
                node.orphan = true;
            }
        }
        // Parent references are untrusted and can form very long chains.
        // Walk iteratively so a malformed journal cannot overflow the stack.
        let mut depths: BTreeMap<String, Option<u32>> = BTreeMap::new();
        for id in self.nodes.keys().filter(|id| *id != &self.root) {
            let mut next = Some(id.as_str());
            let mut chain = Vec::new();
            let mut in_chain = BTreeSet::new();
            let mut depth = 0_u32;
            let mut invalid = false;
            while let Some(id) = next {
                if let Some(known) = depths.get(id) {
                    match known {
                        Some(known) => depth = *known + 1,
                        None => invalid = true,
                    }
                    break;
                }
                if !in_chain.insert(id) {
                    invalid = true;
                    break;
                }
                chain.push(id);
                next = self
                    .nodes
                    .get(id)
                    .and_then(|node| node.parent_id.as_deref());
            }
            if invalid {
                depths.extend(chain.into_iter().map(|id| (id.to_owned(), None)));
            } else {
                for id in chain.into_iter().rev() {
                    depths.insert(id.to_owned(), Some(depth));
                    depth += 1;
                }
            }
        }
        let mut observed_depth = 0;
        let mut observed_coordinator_depth = 0;
        for (id, node) in &mut self.nodes {
            match depths.get(id) {
                Some(Some(depth)) => node.depth = *depth,
                Some(None) => {
                    node.parent_id = None;
                    node.orphan = true;
                }
                None => {}
            }
            if node.observed {
                observed_depth = observed_depth.max(node.depth + 1);
                if node.role.coordinator() {
                    observed_coordinator_depth = observed_coordinator_depth.max(node.depth + 1);
                }
            }
        }
        if observed_coordinator_depth == 0 {
            observed_depth
        } else {
            observed_coordinator_depth
        }
    }

    fn lifecycle(&self) -> Status {
        let status = self
            .nodes
            .get(&self.root)
            .map_or(Status::Unknown, |root| root.status);
        if matches!(status, Status::Unknown | Status::Planned | Status::Admitted)
            && self.nodes.values().any(|node| {
                node.observed && matches!(node.status, Status::Running | Status::Retrying)
            })
        {
            Status::Running
        } else {
            status
        }
    }

    fn finish(
        mut self,
        repo: &RepositoryTarget,
        max_nodes: Option<usize>,
    ) -> Result<RunTopologySnapshot> {
        let root = self.root.clone();
        let family = self.family;
        for (id, totals) in std::mem::take(&mut self.usage) {
            if let Some(node) = self.nodes.get_mut(&id) {
                node.usage = totals.finish();
            }
        }
        let observed_coordination_depth = self.hierarchy();
        let wave_nodes: Vec<_> = self
            .nodes
            .values()
            .map(|node| (node.wave, node.id.clone()))
            .collect();
        for (revision, id) in wave_nodes {
            let status = if self.finalized && revision == 0 {
                WaveStatus::Finalized
            } else if revision == 0 {
                WaveStatus::Admitted
            } else {
                WaveStatus::Provisional
            };
            self.wave(revision, status).node_ids.insert(id);
        }
        let lifecycle = self.lifecycle();
        let root_task_summary = self
            .nodes
            .get(&root)
            .and_then(|node| node.task_summary.clone());
        let mut nodes: Vec<_> = self.nodes.into_values().collect();
        nodes.sort_unstable_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| (a.id != root).cmp(&(b.id != root)))
                .then_with(|| a.orphan.cmp(&b.orphan))
                .then_with(|| b.observed.cmp(&a.observed))
                .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        let now = SystemTime::now();
        if let Some(cap) = max_nodes {
            self.coverage.omitted_nodes += nodes.len().saturating_sub(cap);
            nodes.truncate(cap);
        }
        let bounded = self.projection == Projection::Workbench || max_nodes.is_some();
        for node in nodes.iter_mut().filter(|_| bounded) {
            node.selection.retain_workbench_labels();
            if self.projection == Projection::Workbench {
                if let Some(paths) = node.assigned_paths.as_mut() {
                    paths.retain(|path| !path.chars().any(is_nonprinting_format));
                }
            }
        }
        let retained: BTreeSet<_> = nodes.iter().map(|node| node.id.as_str()).collect();
        let mut waves = Vec::new();
        for mut wave in self.waves.into_values() {
            let had_nodes = !wave.node_ids.is_empty();
            wave.node_ids.retain(|id| retained.contains(id.as_str()));
            if max_nodes.is_some_and(|cap| {
                waves.len() == cap || (wave.revision != 0 && had_nodes && wave.node_ids.is_empty())
            }) {
                self.coverage.omitted_waves += 1;
                continue;
            }
            let edge_count = wave.dependency_edges.len();
            wave.dependency_edges.retain(|edge| {
                retained.contains(edge.from.as_str()) && retained.contains(edge.to.as_str())
            });
            if bounded {
                self.coverage.truncated |= edge_count != wave.dependency_edges.len();
                self.coverage.truncated |= retain_first(&mut wave.trigger_proposal_ids, 128);
                self.coverage.truncated |= retain_first(&mut wave.dependency_edges, 256);
            }
            waves.push(wave);
        }
        let mut reviews = Vec::new();
        for review in self.reviews.into_values() {
            if retained.contains(review.subject_node_id.as_str())
                && retained.contains(review.reviewer_node_id.as_str())
                && max_nodes.is_none_or(|cap| reviews.len() < cap)
            {
                reviews.push(review);
            } else if max_nodes.is_some() {
                self.coverage.omitted_reviews += 1;
            }
        }
        self.coverage.truncated |= self.coverage.omitted_nodes != 0
            || self.coverage.omitted_waves != 0
            || self.coverage.omitted_reviews != 0;
        let mut snapshot = RunTopologySnapshot {
            schema_version: 1,
            projection: self.projection,
            key: Key {
                repo: repo.id.clone(),
                family: family.to_owned(),
                run: self.run.to_owned(),
            },
            revision: String::new(),
            observed_at: normalize::format_rfc3339_utc(now),
            lifecycle,
            observed_coordination_depth,
            root_task_summary,
            nodes,
            waves,
            reviews,
            coverage: self.coverage,
        };
        let mut semantics = serde_json::to_value(&snapshot)?;
        if let Some(object) = semantics.as_object_mut() {
            object.remove("observed_at");
            object.remove("revision");
            if let Some(nodes) = object.get_mut("nodes").and_then(Value::as_array_mut) {
                for node in nodes.iter_mut().filter_map(Value::as_object_mut) {
                    node.remove("elapsed_ms");
                }
            }
        }
        snapshot.revision = sha256_hex(&serde_json::to_vec(&semantics)?);
        for node in &mut snapshot.nodes {
            if let Some(start) = node.started_at.as_deref().and_then(timestamp_ms) {
                let end = node
                    .finished_at
                    .as_deref()
                    .and_then(timestamp_ms)
                    .or_else(|| (!node.status.terminal()).then(|| millis(now)))
                    .or_else(|| node.last_seen_at.as_deref().and_then(timestamp_ms));
                node.elapsed_ms = end.map(|end| end.saturating_sub(start));
            }
        }
        Ok(snapshot)
    }
}

pub(super) fn valid_id(value: &str) -> bool {
    value.trim() == value && normalize_orchestration_node_id(value).is_ok()
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('/')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

fn workbench_label(value: &str) -> bool {
    valid_label(value) && value.split('/').all(|part| !matches!(part, "" | "."))
}

fn retain_first<T: Ord>(values: &mut BTreeSet<T>, cap: usize) -> bool {
    if values.len() <= cap {
        return false;
    }
    *values = std::mem::take(values).into_iter().take(cap).collect();
    true
}

fn is_nonprinting_format(character: char) -> bool {
    // Unicode General Category Cf, plus the line and paragraph separators.
    matches!(
        character,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn field<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| value[*key].as_str())
}

fn number(value: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| value[*key].as_u64())
}

fn clean_summary(text: &str) -> Option<String> {
    let mut words = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty());
    let first = words.next()?;
    Some(
        first
            .chars()
            .chain(words.flat_map(|word| std::iter::once(' ').chain(word.chars())))
            .take(240)
            .collect::<String>()
            .trim_end()
            .to_owned(),
    )
}

fn assigned_paths(value: &Value) -> Option<Vec<String>> {
    let paths = value.as_array()?;
    if paths.is_empty() {
        return Some(Vec::new());
    }
    let paths: BTreeSet<_> = paths
        .iter()
        .filter_map(Value::as_str)
        .filter(|path| {
            path.len() <= 4096
                && !path.contains(['\\', ':'])
                && !path.chars().any(char::is_control)
                && path
                    .split('/')
                    .all(|component| !matches!(component, "" | "." | ".."))
                && crate::sync::normalize_repo_relative_path(path).is_ok()
        })
        .take(64)
        .map(str::to_owned)
        .collect();
    (!paths.is_empty()).then(|| paths.into_iter().collect())
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| u64::try_from(value.as_millis()).ok())
        .unwrap_or_default()
}

fn timestamp_ms(value: &str) -> Option<u64> {
    if let Ok(seconds) = value.parse::<u64>() {
        return seconds.checked_mul(1000);
    }
    let seconds = u64::try_from(parse_timestamp_seconds(value).ok()?).ok()?;
    let fraction = value.split_once('.').map_or(0, |(_, suffix)| {
        suffix
            .bytes()
            .take(3)
            .take_while(u8::is_ascii_digit)
            .enumerate()
            .map(|(i, digit)| u64::from(digit - b'0') * [100, 10, 1][i])
            .sum()
    });
    seconds.checked_mul(1000)?.checked_add(fraction)
}

fn format_millis(value: u64) -> Option<String> {
    let time = UNIX_EPOCH.checked_add(Duration::from_millis(value))?;
    // Constrain dates to the four-digit-year range of the wire contract.
    if value > 253_402_300_799_999 {
        return None;
    }
    let seconds = normalize::format_rfc3339_utc(time);
    Some(format!(
        "{}.{:03}Z",
        seconds.trim_end_matches('Z'),
        value % 1000
    ))
}

fn timestamp(value: &Value) -> Option<String> {
    let ms = value.as_u64().or_else(|| {
        value
            .as_str()
            .filter(|text| text.len() <= 64)
            .and_then(timestamp_ms)
    })?;
    format_millis(ms)
}

#[cfg(test)]
mod tests;
