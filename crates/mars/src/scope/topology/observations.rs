use super::*;
use crate::{
    agent_lifecycle::process_incarnation_is_live,
    artifacts::{ArtifactRunReader, RunArtifactFamily},
    orchestrator::RunId,
};

const ASSIGNMENT_LISTS: &[&str] = &[
    "assignments",
    "worker_assignments",
    "researcher_assignments",
    "auditor_assignments",
];
const REPORT_LISTS: &[&str] = &[
    "orchestrator_reports",
    "worker_reports",
    "audit_reports",
    "auditor_reports",
    "researcher_reports",
];

impl Graph<'_> {
    pub(super) fn read_plan(&mut self, path: &Path) -> bool {
        let mut source = Source::new(self.repo_path, path);
        if let Some(document) = source.json("assignments/supervisor-plan.json") {
            self.plan(&document);
        }
        let missing = source.missing();
        source.finish(&mut self.coverage, "supervisor_plan");
        missing
    }

    fn plan(&mut self, document: &Value) {
        let plan = document
            .get("plan")
            .filter(|value| value.is_object())
            .unwrap_or(document);
        let root = self.root.clone();
        self.role_defaults = json_defaults(plan);
        let summary = self.summary(field(plan, &["task", "root_task_summary"]));
        let config =
            [&plan["defaults"], plan, &self.role_defaults["supervisor"]].map(configured_fields);
        if let Some(node) = self.node(&root) {
            node.status = Status::Planned;
            node.task_summary = summary;
            node.assigned_paths = assigned_paths(&plan["assigned_paths"]);
            for config in config {
                node.selection.merge(&config, Provenance::Configured);
            }
        }
        self.wave(0, WaveStatus::Admitted)
            .node_ids
            .insert(root.clone());
        for (key, role) in assignment_lists() {
            for assignment in array(&plan[key]) {
                self.assignment(assignment, &root, role, 0, Status::Planned, 0);
            }
        }
        let schedule = document
            .get("assignment_schedule")
            .unwrap_or(&plan["assignment_schedule"]);
        self.schedule(schedule, &root);
    }

    fn assignment(
        &mut self,
        value: &Value,
        default_parent: &str,
        fallback: Role,
        wave: u32,
        status: Status,
        level: usize,
    ) {
        if level >= normalize::MAX_ASSIGNMENT_DEPTH
            || self.nodes.len() >= normalize::MAX_ASSIGNMENTS_PER_RUN
        {
            self.coverage.truncated = true;
            return;
        }
        let Some(id) = field(value, &["id", "assignment_id"]).and_then(|id| self.id(id)) else {
            return;
        };
        if id == self.root {
            return;
        }
        let role = field(value, &["role", "role_category"])
            .and_then(Role::from_label)
            .unwrap_or(fallback);
        let config = [
            configured_fields(&self.role_defaults["defaults"]),
            configured_fields(&self.role_defaults[role.model_key()]),
            configured_fields(value),
        ];
        let parent = field(value, &["parent_assignment_id", "parent_id"])
            .and_then(|parent| self.id(parent))
            .unwrap_or_else(|| default_parent.to_owned());
        let task = self.summary(field(value, &["task", "task_summary"]));
        if let Some(node) = self.node(&id) {
            node.role = role;
            node.wave = wave;
            node.parent_id = Some(parent);
            node.status = status;
            node.task_summary = task;
            node.assigned_paths = assigned_paths(&value["assigned_paths"]);
            for defaults in &config {
                node.selection.merge(defaults, Provenance::Configured);
            }
            node.configured = Value::Array(Vec::from(config));
        }
        self.wave(wave, WaveStatus::Provisional)
            .node_ids
            .insert(id.clone());
        for (key, role) in assignment_lists() {
            for child in array(&value[key]) {
                self.assignment(child, &id, role, wave, status, level + 1);
            }
        }
    }

    fn schedule(&mut self, schedule: &Value, root: &str) {
        for row in array(schedule) {
            let Some(id) = field(row, &["assignment_id", "id"]).and_then(|id| self.id(id)) else {
                continue;
            };
            let parent = field(row, &["parent_assignment_id", "parent_id"])
                .and_then(|id| self.id(id))
                .unwrap_or_else(|| root.to_owned());
            if id != root {
                if let Some(node) = self.nodes.get_mut(&id) {
                    node.parent_id = Some(parent);
                }
            }
        }
    }

    pub(super) fn read_revisions(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let mut artifacts = Vec::new();
        for name in source.names("assignments") {
            if let Some(revision) =
                numbered_file(&name, "plan-revision-", ".json").filter(|revision| *revision != 0)
            {
                artifacts.push((revision, name));
            }
        }
        artifacts.sort_unstable();
        for (revision, name) in artifacts {
            let Some(value) = source.json(Path::new("assignments").join(name)) else {
                continue;
            };
            let details = value
                .get("revision")
                .filter(|revision| revision.is_object())
                .unwrap_or(&value);
            if let Some(declared) = number(details, &["revision"]) {
                if declared != u64::from(revision) {
                    continue;
                }
            }
            let status = match field(details, &["status"]).or_else(|| field(&value, &["status"])) {
                Some("finalized") => WaveStatus::Finalized,
                Some("admitted") => WaveStatus::Admitted,
                // Native sidecars are staged before the corresponding journal admission.
                _ => WaveStatus::Provisional,
            };
            for name in [
                "admitted_assignments",
                "assignments",
                "provisional_assignments",
            ] {
                for assignment in array(&value[name]) {
                    let root = self.root.clone();
                    self.assignment(
                        assignment,
                        &root,
                        Role::O1,
                        revision,
                        wave_node_status(status),
                        0,
                    );
                }
            }
            self.revision_details(revision, status, details);
            let root = self.root.clone();
            self.schedule(&value["assignment_schedule"], &root);
        }
        source.finish(&mut self.coverage, "plan_revisions");
    }

    fn revision_details(&mut self, revision: u32, status: WaveStatus, details: &Value) {
        let rationale = self.summary(field(details, &["rationale", "rationale_summary"]));
        let mut ids = BTreeSet::new();
        for value in array(&details["added_o1_assignment_ids"])
            .iter()
            .chain(array(&details["node_ids"]))
        {
            if let Some(id) = value.as_str().and_then(|id| self.id(id)) {
                if let Some(node) = self.node(&id) {
                    node.wave = revision;
                    if node.status == Status::Unknown
                        || (node.status == Status::Planned && status >= WaveStatus::Admitted)
                    {
                        node.status = wave_node_status(status);
                    }
                }
                ids.insert(id);
            }
        }
        let triggers = array(&details["trigger_proposal_ids"])
            .iter()
            .filter_map(Value::as_str)
            .filter(|value| valid_id(value))
            .map(str::to_owned);
        let pairs = array(&details["added_dependency_edges"])
            .iter()
            .filter_map(|pair| Some((pair.get(1)?.as_str()?, pair.get(0)?.as_str()?)));
        let objects = array(&details["dependency_edges"])
            .iter()
            .filter_map(|edge| Some((edge["from"].as_str()?, edge["to"].as_str()?)));
        let edges: Vec<_> = pairs
            .chain(objects)
            .filter_map(|(from, to)| {
                let (from, to) = (self.id(from)?, self.id(to)?);
                (from != to).then_some(Dependency { from, to })
            })
            .collect();
        let wave = self.wave(revision, status);
        wave.node_ids.extend(ids);
        wave.trigger_proposal_ids.extend(triggers);
        wave.dependency_edges.extend(edges);
        if rationale.is_some() {
            wave.rationale_summary = rationale;
        }
        if status >= WaveStatus::Admitted {
            for node in self.nodes.values_mut().filter(|node| node.wave == revision) {
                if node.status == Status::Planned {
                    node.status = Status::Admitted;
                }
            }
        }
    }

    pub(super) fn read_preclaim(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        for record in source.journal("preclaim/decisions.jsonl") {
            let Some(id) = field(&record, &["assignment_id"]).and_then(|id| self.id(id)) else {
                continue;
            };
            let Some(disposition) = field(&record, &["disposition"]).filter(|label| {
                matches!(*label, "claim" | "park" | "reject" | "parked" | "rejected")
            }) else {
                continue;
            };
            let reason = self.summary(field(&record, &["reason"]));
            if let Some(node) = self.node(&id) {
                node.preclaim_disposition = Some(disposition.to_owned());
                match disposition {
                    "park" | "parked" => node.status = Status::Parked,
                    "reject" | "rejected" => node.status = Status::Rejected,
                    _ if matches!(node.status, Status::Unknown | Status::Parked) => {
                        node.status = Status::Admitted
                    }
                    _ => {}
                }
                if disposition != "claim" {
                    let code = if matches!(disposition, "reject" | "rejected") {
                        "preclaim_rejected"
                    } else {
                        "preclaim_parked"
                    };
                    node.error_summary = reason.or_else(|| Some(code.to_owned()));
                } else {
                    node.error_summary = None;
                }
            }
        }
        source.finish(&mut self.coverage, "preclaim_decisions");
    }

    pub(super) fn read_selections(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let direct = Path::new("selection-decisions/assignments");
        for name in source.names(direct).into_iter().filter(|id| valid_id(id)) {
            if let Some(receipt) = source.json(direct.join(&name).join("initial.json")) {
                self.selection_receipt(&name, None, 1, &receipt);
            }
        }
        let nested = Path::new("selection-decisions/nested");
        for parent in source.names(nested).into_iter().filter(|id| valid_id(id)) {
            for worker in source
                .names(nested.join(&parent))
                .into_iter()
                .filter(|id| valid_id(id))
            {
                let directory = nested.join(&parent).join(&worker);
                let mut attempts: Vec<_> = source
                    .names(&directory)
                    .into_iter()
                    .filter_map(|name| Some((numbered_file(&name, "attempt-", ".json")?, name)))
                    .collect();
                attempts.sort_unstable();
                for (attempt, name) in attempts {
                    if let Some(receipt) = source.json(directory.join(name)) {
                        self.selection_receipt(
                            &worker,
                            Some(&parent),
                            u64::from(attempt),
                            &receipt,
                        );
                    }
                }
            }
        }
        source.finish(&mut self.coverage, "selection_decisions");
    }

    fn selection_receipt(
        &mut self,
        raw_id: &str,
        parent: Option<&str>,
        attempt: u64,
        receipt: &Value,
    ) {
        let Some(id) = self.id(raw_id) else { return };
        let parent = parent.and_then(|parent| self.id(parent));
        let error = self.summary(field(receipt, &["error"]));
        let Some(node) = self.node(&id) else { return };
        let attempt = attempt.max(1);
        if attempt < node.attempt {
            return;
        }
        let target_role = if node.role == Role::Unknown && parent.is_some() {
            // Nested launch receipts are written by the worker executor.
            Role::Worker
        } else {
            node.role
        };
        let decisions = array(&receipt["decisions"]);
        let standalone = !receipt.is_array() && decisions.is_empty();
        for value in standalone
            .then_some(receipt)
            .into_iter()
            .chain(decisions)
            .chain(array(receipt))
        {
            if field(value, &["assignment_id"]).is_some_and(|id| id != raw_id) {
                continue;
            }
            let role = field(value, &["role"]).and_then(Role::from_label);
            if (!standalone || value.get("role").is_some()) && role != Some(target_role) {
                continue;
            }
            // The scheduler uses zero for initial dispatch. Nested receipts
            // use the enclosing attempt number, which is already one-based.
            let decision_attempt = number(value, &["attempt"]).unwrap_or(attempt).max(1);
            if decision_attempt < attempt || !node.advance_attempt(Some(decision_attempt)) {
                continue;
            }
            node.role = target_role;
            if node.parent_id.is_none() {
                node.parent_id.clone_from(&parent);
            }
            let provenance = value.get("provenance").unwrap_or(value);
            let choice = provenance
                .pointer("/choice/candidate")
                .or_else(|| value.get("selected"))
                .or_else(|| value.get("selection"))
                .unwrap_or(value);
            node.selection.merge(choice, Provenance::Selected);
            if field(receipt, &["error", "error_code"]).is_some()
                || matches!(
                    field(provenance, &["status"]),
                    Some("fail_closed" | "refused")
                )
            {
                node.error_summary = error
                    .clone()
                    .or_else(|| Some("selection_refused".to_owned()));
                node.set_status(Status::Rejected, None);
            }
        }
    }

    pub(super) fn resolve_root(&mut self, events: &[Value]) {
        let root = events
            .iter()
            .filter_map(|event| {
                let role = field(event, &["role"]).and_then(Role::from_label)?;
                let parent = event.get("parent").or_else(|| event.get("parent_id"))?;
                if !matches!(role, Role::Root | Role::O2) || !parent.is_null() {
                    return None;
                }
                let id = self.id(field(event, &["node", "node_id"])?)?;
                Some((id, role))
            })
            .min_by_key(|(id, role)| (id != &self.root, *role != Role::Root));
        if let Some((id, _)) = root {
            self.root = id;
        }
    }

    pub(super) fn read_fallback_events(&mut self, repo: &RepositoryTarget, path: &Path) {
        let Ok(events) = normalize::read_fallback_events(repo, self.family, self.run, path) else {
            self.coverage.unavailable_sources.push("legacy_events");
            return;
        };
        for event in events {
            let payload = &event.payload;
            if payload["synthetic"] == true {
                continue;
            }
            let status = match payload["source"].as_str() {
                Some("queue.tsv") => status_field(&payload["task"], &["status"]),
                Some("STATE.tsv") => status_field(&payload["state"], &["status", "current_phase"]),
                Some("HEARTBEAT.tsv") => status_field(&payload["heartbeat"], &["status", "phase"]),
                _ => report_status(&payload["report"]),
            };
            if let Ok(event) = serde_json::to_value(event) {
                self.event(&event, status);
            }
        }
    }

    pub(super) fn event(&mut self, event: &Value, status_override: Option<Status>) {
        let Some(kind) = field(event, &["kind"]) else {
            return;
        };
        let Some(id) = field(event, &["node", "node_id"]).and_then(|id| self.id(id)) else {
            return;
        };
        let payload = &event["payload"];
        let at = timestamp(&event["ts"]);
        let label = field(payload, &["status", "lifecycle"]).unwrap_or(kind);
        let revision = number(payload, &["revision", "plan_revision"])
            .and_then(|value| u32::try_from(value).ok());
        self.event_count += 1;
        let status = if kind == "plan_revision_admitted" || label == "plan_revision_admitted" {
            if let Some(revision) = revision {
                self.revision_details(revision, WaveStatus::Admitted, payload);
            }
            Some(Status::Running)
        } else {
            status_override.or_else(|| event_status(kind, label, payload))
        };
        if id == self.root {
            match label {
                "awaiting_human" | "paused" => {
                    let admitted = self.admitted_revision();
                    self.pause_transition = Some((revision.unwrap_or(admitted), true));
                }
                "awaiting_human_resumed" | "awaiting_human_resolved" | "resumed" => {
                    self.pause_transition =
                        Some((revision.unwrap_or_else(|| self.admitted_revision()), false));
                }
                _ => {}
            }
        }
        let edge = &payload["supervision_edge"];
        let explicit_child = field(edge, &["child_agent_id"]).and_then(|id| self.id(id));
        let explicit_parent = field(edge, &["parent_agent_id"]).and_then(|id| self.id(id));
        let journal_parent = field(event, &["parent", "parent_id"]).and_then(|id| self.id(id));
        if let Some(child) = explicit_child {
            if edge.get("parent_agent_id").is_some()
                && (explicit_parent.is_some() || edge["parent_agent_id"].is_null())
            {
                self.explicit_parents.insert(child.clone(), explicit_parent);
            }
            let category =
                field(edge, &["role_category", "legacy_role"]).and_then(Role::from_label);
            let paths = assigned_paths(&edge["write_boundary"]);
            if let Some(role) = category {
                self.observed_roles.insert(child.clone(), role);
            }
            if let Some(node) = self.node(&child) {
                if let Some(role) = category {
                    node.role = role;
                }
                if node.assigned_paths.is_none() {
                    node.assigned_paths = paths;
                }
            }
        } else if let Some(parent) = journal_parent {
            // A structured edge always beats the legacy parent field.
            self.explicit_parents
                .entry(id.clone())
                .or_insert(Some(parent));
        }

        let transition = &payload["role_transition"];
        let transition_role = (transition["decision"] == "granted")
            .then(|| {
                Some((
                    self.id(transition["agent_id"].as_str()?)?,
                    Role::from_label(transition["to_category"].as_str()?)?,
                ))
            })
            .flatten();
        let fallback_summary = self.summary(field(payload, &["task", "task_summary"]));
        if let Some(node) = self.node(&id) {
            if node.advance_attempt(number(payload, &["attempt"])) {
                node.mark_seen(at.clone());
                if let Some(role) = field(edge, &["role_category", "legacy_role"])
                    .or_else(|| field(event, &["role"]))
                    .and_then(Role::from_label)
                {
                    node.role = role;
                }
                if node.task_summary.is_none() {
                    node.task_summary = fallback_summary;
                }
                if let Some(status) = status {
                    if kind != "claim" || matches!(node.status, Status::Unknown | Status::Planned) {
                        node.set_status(status, at.clone());
                    }
                }
                if matches!(kind, "spawn" | "status") {
                    node.selection.merge(payload, Provenance::LaunchRequested);
                }
                if status == Some(Status::Running) && node.started_at.is_none() {
                    node.started_at = at.clone();
                }
            }
        }
        if let Some((id, role)) = transition_role {
            self.observed_roles.insert(id.clone(), role);
            if let Some(node) = self.node(&id) {
                node.role = role;
                node.mark_seen(at.clone());
            }
        }
        if kind == "gate" || payload.get("gate_ownership").is_some() {
            self.gate(&id, payload, at);
        }
    }

    fn gate(&mut self, event_node: &str, payload: &Value, at: Option<String>) {
        let ownership = &payload["gate_ownership"];
        let subject = field(ownership, &["task_id"]).and_then(|id| self.id(id));
        let task = subject.as_deref().unwrap_or(event_node);
        if let Some(owner) = field(ownership, &["owner_agent_id"]).and_then(|id| self.id(id)) {
            self.gate_owners.insert(task.to_owned(), owner);
        }
        let parent = self
            .gate_owners
            .get(task)
            .cloned()
            .unwrap_or_else(|| event_node.to_owned());
        let denial = payload
            .get("denial")
            .or_else(|| payload.get("gate_denial"))
            .unwrap_or(payload);
        let gate_name = field(denial, &["gate_id", "denial_id", "gate"]).filter(|id| valid_id(id));
        let identity = format!("{}\0{}", task, gate_name.unwrap_or("acceptance"));
        let id = format!("gate-{}", sha256_hex(identity.as_bytes()));
        let gate_status = report_status(payload)
            .or_else(|| status_field(payload, &["status"]))
            .or_else(|| (ownership.is_object()).then_some(Status::Admitted));
        let wave = self.nodes.get(&parent).map_or(0, |node| node.wave);
        if let Some(node) = self.node(&id) {
            node.assignment_id = None;
            node.role = Role::Gate;
            node.wave = wave;
            node.parent_id = Some(parent);
            node.mark_seen(at.clone());
            if let Some(status) = gate_status {
                node.set_status(status, at);
            }
        }
    }

    pub(super) fn read_heartbeat(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        for value in source.journal("liveness/heartbeat.jsonl") {
            let root = self.root.clone();
            let id = match field(&value, &["assignment_id", "task_id", "node"]) {
                Some(raw) => match self.id(raw) {
                    Some(id) => id,
                    None => continue,
                },
                None => root,
            };
            let at = timestamp(&value["timestamp"]).or_else(|| timestamp(&value["ts"]));
            let phase = field(&value, &["phase"]).unwrap_or_default();
            let label = field(&value, &["status"]).unwrap_or(phase);
            let status = event_status(phase, label, &value)
                .or_else(|| (phase == "initialized").then_some(Status::Running));
            if let Some(node) = self.node(&id) {
                let fresh = at
                    .as_ref()
                    .zip(node.last_seen_at.as_ref())
                    .is_none_or(|(at, seen)| at > seen);
                node.mark_seen(at.clone());
                if fresh && !matches!(phase, "gate" | "journal" | "claim" | "finalizing") {
                    if let Some(status) = status {
                        node.set_status(status, at.clone());
                    }
                }
                if node.started_at.is_none() && matches!(phase, "initialized" | "spawn") {
                    node.started_at = at;
                }
            }
        }
        source.finish(&mut self.coverage, "heartbeat");
    }

    pub(super) fn read_registry(&mut self, repo: &RepositoryTarget) {
        let mut source = Source::new(&repo.path, &repo.path);
        if let Some(registry) = source.json(".mars/agents/registry.json") {
            let mut latest = BTreeMap::new();
            for process in array(registry.get("processes").unwrap_or(&registry)) {
                if field(process, &["run_id"]) != Some(self.run)
                    || field(process, &["repo"]).map(Path::new) != Some(repo.path.as_path())
                {
                    continue;
                }
                let (Some(launched), Some(pid), Some(raw_id), Some(incarnation)) = (
                    number(process, &["launch_timestamp_ms"]).filter(|value| *value > 0),
                    number(process, &["pid"])
                        .and_then(|pid| u32::try_from(pid).ok())
                        .filter(|pid| *pid > 0),
                    field(process, &["task_id"]),
                    field(process, &["process_start_time"]),
                ) else {
                    continue;
                };
                // Native supervisors register their role as their task ID.
                // Only the exact family/role pair may alias the run's root.
                let id = match (self.family, raw_id, field(process, &["role"])) {
                    ("o2", "supervise", Some("supervise"))
                    | ("o2", "supervisor", Some("supervisor"))
                    | ("autopilot", "autopilot", Some("autopilot")) => self.root.clone(),
                    ("o2", "supervisor", _) => continue,
                    _ => {
                        let Some(id) = self.id(raw_id) else { continue };
                        id
                    }
                };
                if self.nodes.contains_key(&id)
                    && latest
                        .get(&id)
                        .is_none_or(|(prior, _, _, _)| launched > *prior)
                {
                    latest.insert(id, (launched, pid, incarnation, process));
                }
            }
            for (id, (launched, pid, incarnation, process)) in latest {
                let Some(launch_time) = format_millis(launched) else {
                    continue;
                };
                let role = field(process, &["role"]).and_then(Role::from_label);
                let alive = process_incarnation_is_live(pid, incarnation).ok();
                if id == self.root && alive == Some(true) {
                    self.registry_live_at = Some(launched);
                }
                let parent = field(process, &["parent"]).and_then(|id| self.id(id));
                if let Some(node) = self.node(&id) {
                    if node
                        .started_at
                        .as_ref()
                        .and_then(|value| timestamp_ms(value))
                        .is_some_and(|start| launched / 1000 < start / 1000)
                    {
                        continue;
                    }
                    node.pid_alive = alive;
                    node.mark_seen(Some(launch_time.clone()));
                    if node.role == Role::Unknown {
                        node.role = role.unwrap_or_default();
                    }
                    if node.parent_id.is_none() {
                        node.parent_id = parent;
                    }
                    if node.started_at.is_none() {
                        node.started_at = Some(launch_time);
                    }
                    if alive == Some(true)
                        && matches!(
                            node.status,
                            Status::Unknown
                                | Status::Planned
                                | Status::Admitted
                                | Status::Retrying
                                | Status::Stale
                        )
                    {
                        node.set_status(Status::Running, None);
                    } else if alive == Some(false)
                        && matches!(node.status, Status::Running | Status::Retrying)
                    {
                        node.set_status(Status::Stale, None);
                    }
                }
            }
        }
        source.finish(&mut self.coverage, "agent_registry");
    }

    fn admitted_revision(&self) -> u32 {
        self.waves
            .iter()
            .rev()
            .find(|(_, wave)| wave.status >= WaveStatus::Admitted)
            .map_or(0, |(revision, _)| *revision)
    }

    pub(super) fn read_pause(&mut self, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let revision = self.admitted_revision();
        let relative = PathBuf::from(format!("pause/awaiting-human-state-r{revision}.json"));
        let state = source.json(relative);
        let valid = state
            .as_ref()
            .filter(|value| value["run_id"] == self.run)
            .filter(|value| {
                number(value, &["revision"]).is_none_or(|value| value == u64::from(revision))
            })
            .filter(|value| {
                value
                    .pointer("/paused_report/plan_revisions")
                    .and_then(Value::as_array)
                    .is_none_or(|revisions| revisions.len() == revision as usize)
            })
            .is_some();
        let reopened = self
            .registry_live_at
            .zip(source.modified.map(millis))
            .is_some_and(|(started, paused)| started > paused);
        let journal_paused = self.pause_transition == Some((revision, true));
        let journal_resumed = self.pause_transition == Some((revision, false));
        let root = self.root.clone();
        if let Some(node) = self.node(&root) {
            if journal_paused || (valid && !reopened && !journal_resumed) {
                node.set_status(Status::AwaitingHuman, None);
            } else if (reopened || journal_resumed) && node.status == Status::AwaitingHuman {
                node.set_status(Status::Running, None);
            }
        }
        source.finish(&mut self.coverage, "pause_state");
    }

    pub(super) fn read_reports(&mut self, repo: &RepositoryTarget, path: &Path) {
        let mut source = Source::new(self.repo_path, path);
        let report_dir = Path::new("reports");
        let mut files: Vec<_> = source
            .names(report_dir)
            .into_iter()
            .filter(|name| name.ends_with(".json"))
            .map(|name| report_dir.join(name))
            .collect();
        let final_relative = Path::new(match self.family {
            "o2" => "reports/supervisor-final.json",
            "consult" => "consultant-report.json",
            _ => "final-report.json",
        });
        files.retain(|name| name != final_relative);
        let (final_relative, final_report) = match source.json(final_relative) {
            None if self.family == "consult" => {
                let relative = Path::new("trusted/consultant-report.json");
                (relative, source.json(relative))
            }
            report => (final_relative, report),
        };
        let reader = final_report
            .as_ref()
            .and_then(|_| authenticated_reader(repo, self.family, self.run, path));
        for file in files {
            let Some(report) = source.json(&file) else {
                continue;
            };
            let evidence = report_evidence(reader.as_ref(), &file, &report);
            let default_id = file
                .file_stem()
                .and_then(|name| name.to_str())
                .filter(|id| self.nodes.contains_key(*id));
            self.report(&report, default_id, None, evidence, 0);
        }
        if let Some(report) = final_report {
            let root = self.root.clone();
            if field(&report, &["run_id"]).is_none_or(|id| id == self.run) {
                let evidence = report_evidence(reader.as_ref(), final_relative, &report);
                self.report(&report, Some(&root), None, evidence, 0);
                self.finalized = self
                    .nodes
                    .get(&root)
                    .is_some_and(|node| node.status.terminal())
                    && status_field(&report, &["run_lifecycle", "lifecycle"])
                        != Some(Status::AwaitingHuman);
                for revision in array(&report["plan_revisions"]) {
                    if let Some(number) =
                        number(revision, &["revision"]).and_then(|value| u32::try_from(value).ok())
                    {
                        let status = if self.finalized {
                            WaveStatus::Finalized
                        } else {
                            WaveStatus::Admitted
                        };
                        self.revision_details(number, status, revision);
                    }
                }
            }
        }
        if self.finalized {
            for wave in self
                .waves
                .values_mut()
                .filter(|wave| wave.status == WaveStatus::Admitted)
            {
                wave.status = WaveStatus::Finalized;
            }
        }
        source.finish(&mut self.coverage, "reports");
    }

    fn report(
        &mut self,
        value: &Value,
        id_hint: Option<&str>,
        parent: Option<&str>,
        evidence: Evidence,
        level: usize,
    ) {
        if level >= normalize::MAX_ASSIGNMENT_DEPTH {
            self.coverage.truncated = true;
            return;
        }
        let root_report = level == 0 && id_hint == Some(self.root.as_str());
        let id = if root_report {
            id_hint.map(str::to_owned)
        } else {
            field(value, &["id", "assignment_id"])
                .or(id_hint)
                .and_then(|id| self.id(id))
        };
        let status = status_field(value, &["execution_status"]).or_else(|| report_status(value));
        let at = timestamp(&value["finished_at"]).or_else(|| timestamp(&value["timestamp"]));
        let review_ids = array(&value["reviewed_worker_ids"]);
        let report_role = field(value, &["role"]).and_then(Role::from_label);
        let review = !review_ids.is_empty() || report_role == Some(Role::Auditor);
        let outcome = review.then(|| review_verdict(value, status)).flatten();
        if let Some(ref id) = id {
            let summary = self.summary(field(value, &["task", "task_summary"]));
            let paths = assigned_paths(&value["assigned_paths"]);
            if let Some(node) = self.node(id) {
                if node.advance_attempt(number(value, &["attempt"])) {
                    node.mark_seen(at.clone());
                    node.selection.merge(value, Provenance::Configured);
                    if let Some(role) = report_role.or(review.then_some(Role::Auditor)) {
                        node.role = role;
                    }
                    if node.parent_id.is_none() {
                        node.parent_id = parent.map(str::to_owned);
                    }
                    if let Some(status) = status {
                        node.set_status(status, at.clone());
                    }
                    if node.task_summary.is_none() {
                        node.task_summary = summary;
                    }
                    if node.assigned_paths.is_none() {
                        node.assigned_paths = paths;
                    }
                    if outcome.is_some() {
                        node.review_verdict = outcome;
                    }
                }
            }
            for subject in review_ids
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|subject| self.id(subject))
                .collect::<Vec<_>>()
            {
                if subject == *id {
                    continue;
                }
                let Some(subject_node) = self.node(&subject) else {
                    continue;
                };
                if subject_node.parent_id.is_none() {
                    subject_node.parent_id = parent.map(str::to_owned);
                }
                let key = (id.clone(), subject.clone());
                if self
                    .reviews
                    .get(&key)
                    .is_none_or(|review| evidence >= review.evidence)
                {
                    self.reviews.insert(
                        key,
                        Review {
                            reviewer_node_id: id.clone(),
                            subject_node_id: subject,
                            execution_status: status.unwrap_or_default(),
                            outcome,
                            evidence,
                        },
                    );
                }
            }
        }
        for key in REPORT_LISTS {
            for child in array(&value[*key]) {
                self.report(child, None, id.as_deref().or(parent), evidence, level + 1);
            }
        }
    }
}

fn assignment_lists() -> impl Iterator<Item = (&'static str, Role)> {
    ASSIGNMENT_LISTS
        .iter()
        .copied()
        .zip([Role::O1, Role::Worker, Role::Researcher, Role::Auditor])
}

fn json_defaults(plan: &Value) -> Value {
    let mut roles = plan["role_models"].as_object().cloned().unwrap_or_default();
    let mut defaults = configured_fields(&plan["defaults"]);
    if let (Some(defaults), Some(config)) = (
        defaults.as_object_mut(),
        configured_fields(plan).as_object(),
    ) {
        defaults.extend(config.clone());
    }
    roles.insert("defaults".to_owned(), defaults);
    Value::Object(roles)
}

fn configured_fields(value: &Value) -> Value {
    let mut result = serde_json::Map::new();
    for (field_name, aliases) in [
        ("runtime", &["runtime", "default_runtime"][..]),
        ("model", &["model", "default_model"]),
        (
            "reasoning_effort",
            &["reasoning_effort", "default_reasoning_effort", "effort"],
        ),
        ("service_tier", &["service_tier", "default_service_tier"]),
    ] {
        if let Some(label) = field(value, aliases).filter(|label| valid_label(label)) {
            result.insert(field_name.to_owned(), Value::String(label.to_owned()));
        }
    }
    Value::Object(result)
}

fn numbered_file(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let text = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    let number = text.parse::<u32>().ok()?;
    (number.to_string() == text).then_some(number)
}

fn wave_node_status(status: WaveStatus) -> Status {
    match status {
        WaveStatus::Provisional => Status::Planned,
        WaveStatus::Admitted | WaveStatus::Finalized => Status::Admitted,
    }
}

fn status_field(value: &Value, keys: &[&str]) -> Option<Status> {
    keys.iter()
        .filter_map(|key| value[*key].as_str())
        .find_map(Status::from_label)
}

fn report_status(value: &Value) -> Option<Status> {
    status_field(value, &["run_lifecycle", "lifecycle", "status", "result"]).or_else(|| {
        if value["rejected"] == true {
            Some(Status::Rejected)
        } else if value["accepted"] == true || value["success"] == true {
            Some(Status::Succeeded)
        } else if value["success"] == false {
            Some(Status::Failed)
        } else {
            None
        }
    })
}

fn event_status(kind: &str, label: &str, payload: &Value) -> Option<Status> {
    match kind {
        "accept" => Some(Status::Succeeded),
        "reject" => match Status::from_label(label) {
            Some(Status::Failed | Status::Cancelled) => Status::from_label(label),
            _ => Some(Status::Rejected),
        },
        "escalate" if matches!(label, "escalate" | "escalated") => Some(Status::Parked),
        "spawn" => Some(Status::Running),
        "claim"
            if matches!(
                field(payload, &["action", "disposition"]),
                None | Some("claim" | "claimed" | "acquired")
            ) =>
        {
            Some(Status::Admitted)
        }
        "gate" | "journal" => None,
        _ if label == "final" => report_status(payload),
        _ => Status::from_label(label),
    }
}

fn review_verdict(value: &Value, status: Option<Status>) -> Option<Verdict> {
    match field(value, &["review_verdict", "verdict", "outcome"]) {
        Some("approve" | "approved") => Some(Verdict::Approve),
        Some("request_changes") => Some(Verdict::RequestChanges),
        Some("reject" | "rejected") => Some(Verdict::Reject),
        Some("inconclusive") => Some(Verdict::Inconclusive),
        Some("blocked") => Some(Verdict::Blocked),
        _ if value["accepted"] == true => Some(Verdict::Approve),
        _ if value["rejection_kind"] == "implementation_defect" => Some(Verdict::RequestChanges),
        _ if status == Some(Status::Failed) => Some(Verdict::Inconclusive),
        _ if value["rejected"] == true || status == Some(Status::Rejected) => Some(Verdict::Reject),
        _ => None,
    }
}

fn authenticated_reader(
    repo: &RepositoryTarget,
    family: &str,
    run: &str,
    path: &Path,
) -> Option<ArtifactRunReader> {
    let family = match family {
        "o2" => RunArtifactFamily::Supervise,
        "autopilot" => RunArtifactFamily::Autopilot,
        "inbox" => RunArtifactFamily::Inbox,
        "consult" => RunArtifactFamily::Consult,
        _ => return None,
    };
    let id = RunId::new(run).ok()?;
    let reader = ArtifactRunReader::open(&repo.path, family, &id).ok()?;
    (reader.run_path() == path).then_some(reader)
}

fn report_evidence(
    reader: Option<&ArtifactRunReader>,
    relative: &Path,
    observed: &Value,
) -> Evidence {
    let verified = reader
        .and_then(|reader| reader.read(relative).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if verified.as_ref() == Some(observed) {
        Evidence::Authenticated
    } else {
        Evidence::Observed
    }
}
