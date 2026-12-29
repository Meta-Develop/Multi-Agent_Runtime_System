//! Plan, launch, and reduction bindings for read-only exploration waves.
use super::*;
use crate::{
    artifacts::state_auth::AuthenticationDomain,
    sharding::{
        token_reservation, ExplorationRole, ShardManifest, ShardedGoal, ASSIGNMENT_PREFIX,
        REVIEW_LENS_COUNT, TOKENS_PER_DISPATCH,
    },
};
use anyhow::ensure;

const MANIFEST_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0shard-manifest\0v1\0");
const MANIFEST_PATH: &str = "assignments/shard-manifest.json";
const SNAPSHOT_NOTE: &str = "exploration snapshot: ";
pub(super) const SUPERVISOR_PEER_ADVISORY_COORDINATOR_ID: &str =
    "supervisor-peer-advisory-coordinator";

/// Supervisor-provisioned Phase 1 peer-advisory wave contract for concurrent
/// read-only `researcher` exploration shards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ShardedPeerAdvisoryWave {
    pub(super) wave_id: String,
    pub(super) logical_channel: String,
    pub(super) coordinator_id: String,
    pub(super) shard_ids: Vec<String>,
    pub(super) limits: crate::messaging::PeerAdvisoryLimits,
}

/// Returns the Phase 1 peer-advisory wave specification when opt-in sharing is
/// enabled for a concurrent (`>= 2` shards) `researcher` exploration manifest.
///
/// The default (`peer_advisory_sharing == false`) returns `None`, keeping peer
/// sharing completely disabled unless explicitly opted in.
pub(super) fn peer_advisory_wave(
    metadata: &SupervisorPlanMetadata,
) -> Option<ShardedPeerAdvisoryWave> {
    let manifest = metadata.shard_manifest.as_deref()?;
    if !manifest.goal.peer_advisory_sharing
        || manifest.goal.role != ExplorationRole::Researcher
        || manifest.shards.len() < 2
    {
        return None;
    }
    let digest_prefix: String = manifest
        .sha256
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .take(16)
        .collect();
    if digest_prefix.is_empty() {
        return None;
    }
    let wave_id = format!("explore-{digest_prefix}");
    let logical_channel = crate::messaging::peer_advisory_logical_channel(&wave_id).ok()?;
    Some(ShardedPeerAdvisoryWave {
        wave_id,
        logical_channel,
        coordinator_id: SUPERVISOR_PEER_ADVISORY_COORDINATOR_ID.to_string(),
        shard_ids: manifest
            .shards
            .iter()
            .map(|shard| shard.id.clone())
            .collect(),
        limits: manifest.goal.peer_advisory_limits.unwrap_or_default(),
    })
}

/// Provisions the opt-in `peer-advisory/<wave-id>` channel for concurrent
/// `researcher` exploration shards and records structured provisioning
/// evidence in the run's orchestration journal.
pub(super) fn provision_peer_advisory_wave(
    run_directory: &Path,
    metadata: &SupervisorPlanMetadata,
    run_id: &str,
    journal: &mut Option<OrchestrationEventJournal>,
    writer: &mut ArtifactRunWriter,
) -> Result<Option<ShardedPeerAdvisoryWave>> {
    let Some(wave) = peer_advisory_wave(metadata) else {
        return Ok(None);
    };
    let mut participants = Vec::with_capacity(wave.shard_ids.len().saturating_add(1));
    participants.push(wave.coordinator_id.clone());
    participants.extend(wave.shard_ids.iter().cloned());
    let provisioned = super::messaging_bridge::provision_supervisor_peer_advisory_channel(
        run_directory,
        &wave.coordinator_id,
        &wave.wave_id,
        participants.iter().map(String::as_str),
        participants.iter().map(String::as_str),
        wave.limits,
    )
    .context("failed to provision opt-in sharded exploration peer-advisory channel")?;
    super::journal::record_peer_advisory_event_strict(
        journal,
        writer,
        run_id,
        None,
        OrchestrationRole::Supervisor,
        json!({
            "peer_advisory_event_kind": "channel_provisioned",
            "wave_id": wave.wave_id,
            "channel": wave.logical_channel,
            "channel_id": provisioned.channel_id,
            "shard_count": wave.shard_ids.len(),
            "member_count": provisioned.members.len(),
            "limits": wave.limits,
        }),
    )?;
    Ok(Some(wave))
}

/// Looks up the active supervisor-provisioned peer-advisory wave bound to a
/// `researcher` exploration shard assignment, if opt-in sharing is active.
pub(super) fn scoped_peer_advisory_wave_for_assignment(
    run_directory: &Path,
    assignment: &OrchestratorAssignment,
) -> Result<Option<(String, String, crate::messaging::PeerAdvisoryLimits)>> {
    if !is_shard(assignment) || assignment.role != AgentRole::Researcher {
        return Ok(None);
    }
    super::messaging_bridge::provisioned_peer_advisory_wave_for_task(run_directory, &assignment.id)
}

/// Starts the Phase 1 scoped loopback IPC binding (`message`, `read_messages`,
/// `acknowledge`) for one admitted `researcher` exploration shard when opt-in
/// peer-advisory sharing is provisioned for the run.
pub(super) fn start_scoped_shard_peer_advisory_messaging(
    run_directory: &Path,
    run_id: &str,
    assignment: &OrchestratorAssignment,
) -> Result<Option<crate::messaging::transport::AssignmentMessagingServer>> {
    let Some((wave_id, _, _)) =
        scoped_peer_advisory_wave_for_assignment(run_directory, assignment)?
    else {
        return Ok(None);
    };
    let server = super::messaging_bridge::start_scoped_peer_advisory_messaging(
        run_directory,
        run_id,
        &assignment.id,
        &wave_id,
    )?;
    Ok(Some(server))
}

/// Prompt instructions for a researcher shard bound to a scoped peer-advisory
/// channel. Peer advisories are strictly advisory and never alter read-only
/// confinement, assigned shard paths, or zero-diff custody.
pub(super) fn peer_advisory_instructions(
    logical_channel: &str,
    limits: &crate::messaging::PeerAdvisoryLimits,
) -> String {
    format!(
        "\n\nOpt-in scoped peer-advisory sharing is active on channel {logical_channel}.\n\
         Your loopback messaging endpoint is restricted strictly to `message`, `read_messages`, and `acknowledge` on this channel (max {} messages per lane, {} per run, {} messages / {} bytes per unread batch).\n\
         Share concise repository-relative `finding`, `dead_end`, `coverage_update`, or `question` advisories without host paths or secrets.\n\
         Peer messages are strictly advisory: keep read-only confinement, inspect every exact assigned shard file, maintain zero diffs, and verify any peer note within your own scope.\n",
        limits.max_messages_per_lane,
        limits.max_messages_per_run,
        limits.max_unread_batch_messages,
        limits.max_unread_batch_bytes,
    )
}

/// Appends the dynamic scoped peer-advisory channel instructions followed by
/// the static scoped peer-advisory loopback protocol appendix expected by
/// `ExternalAgentCommand::verify_assignment_messaging_protocol_instructions`.
pub(super) fn render_prompt_with_scoped_peer_advisory_instructions(
    prompt: String,
    logical_channel: &str,
    limits: &crate::messaging::PeerAdvisoryLimits,
) -> Result<String> {
    let with_instructions = format!(
        "{prompt}{}",
        peer_advisory_instructions(logical_channel, limits)
    );
    crate::external_agent::render_prompt_with_scoped_peer_advisory_protocol_appendix(
        with_instructions,
    )
}

impl ExplorationRole {
    fn agent_role(self) -> AgentRole {
        match self {
            Self::Researcher => AgentRole::Researcher,
            Self::Auditor => AgentRole::Auditor,
        }
    }
}

pub(super) fn lower(
    repo: &Path,
    goal: ShardedGoal,
    task_file: Option<PathBuf>,
) -> Result<LoadedSupervisorPlan> {
    let manifest = planning::enumerate_exploration_shards(repo, goal)?;
    let role = manifest.goal.role.agent_role();
    let assignments = manifest
        .shards
        .iter()
        .map(|shard| {
            json!({
                    "id": shard.id,
                    "phase": "execution",
                    "role": role,
                    "role_category": role.authority_category(),
                    "runtime": "codex",
                    "assigned_paths": shard.paths(),
            "semantic_symbols": shard.symbols(),
                    "notes": format!("{SNAPSHOT_NOTE}{}", manifest.snapshot_oid),
                })
        })
        .collect::<Vec<_>>();
    let frozen = crate::selection::routing_policy::load_routing_policy(repo)?;
    let value = json!({
        "task": manifest.goal.task,
        "task_file": task_file,
        "max_depth": MIN_SUPERVISOR_DEPTH,
        "max_child_assignments": manifest.shard_count,
        "max_child_retries": 0,
        "max_gate_corrections": 0,
        "semantic_coordination": "off",
        "resolved_routing_policy": frozen,
        "run_budget": {
            "hard_tokens": manifest.goal.hard_tokens,
            "role_token_reservations": {
                "researcher": TOKENS_PER_DISPATCH,
                "auditor": TOKENS_PER_DISPATCH,
            }
        },
        "assignments": assignments,
        "shard_manifest": manifest,
    });
    super::plan_api::parse_supervisor_plan_with_consultant(&serde_json::to_string(&value)?)
}

#[inline(never)]
pub(super) fn parse_manifest(value: Option<&Value>) -> Result<Option<Box<ShardManifest>>> {
    value
        .map(|manifest| serde_json::from_value(manifest.clone()))
        .transpose()
        .context("invalid shard_manifest")
}

#[inline(never)]
pub(super) fn validate_plan(
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
    repo: Option<&Path>,
) -> Result<()> {
    let Some(manifest) = &metadata.shard_manifest else {
        ensure!(
            plan.assignments
                .iter()
                .all(|assignment| !is_shard(assignment)),
            "exploration shard assignments require a shard_manifest"
        );
        return Ok(());
    };
    manifest.validate_digest()?;
    if let Some(repo) = repo {
        manifest.verify(repo)?;
    }
    let role = manifest.goal.role.agent_role();
    ensure!(
        plan.task == manifest.goal.task
            && plan.max_child_assignments == manifest.shard_count
            && plan.max_child_retries == 0
            && plan.max_gate_corrections == 0
            && plan.review_lenses.len() == REVIEW_LENS_COUNT
            && plan.review_aggregation_policy == ReviewAggregationPolicy::default()
            && plan.semantic_coordination == SemanticCoordinationMode::Off
            && metadata.execution_target.is_none()
            && metadata.dynamic_o1_expansion.is_none()
            && metadata.evidence_only_reaudit.is_none()
            && metadata.generated_follow_up.is_none()
            && metadata
                .run_budget
                .limits
                .hard_tokens
                .is_some_and(|limit| (token_reservation(manifest.shard_count)
                    ..=manifest.goal.hard_tokens)
                    .contains(&limit))
            && metadata.run_budget.reservation_tokens(role) == Some(TOKENS_PER_DISPATCH)
            && metadata.run_budget.reservation_tokens(AgentRole::Auditor)
                == Some(TOKENS_PER_DISPATCH)
            && plan.assignments.len() == manifest.shard_count,
        "sharded exploration plan differs from its manifest or uses incompatible launch authority"
    );
    for ((assignment, entry), shard) in plan
        .assignments
        .iter()
        .zip(&metadata.assignment_schedule)
        .zip(&manifest.shards)
    {
        ensure!(
            assignment.id == shard.id
                && assignment.role == role
                && assignment.role_category == Some(role.authority_category())
                && !assignment.category_is_operator_override()
                && assignment.phase == AssignmentPhase::Execution
                && assignment.runtime == Some(SupervisorRuntime::Codex)
                && assignment.assigned_paths == shard.paths()
                && assignment.task.is_none()
                && assignment.worker_assignments.is_empty()
                && assignment.licensed_breakage.is_none()
                && assignment.semantic_symbols == shard.symbols()
                && assignment.semantic_modules.is_empty()
                && snapshot(assignment) == Some(manifest.snapshot_oid.as_str())
                && entry.parent_assignment_id.is_none(),
            "exploration assignment '{}' differs from its manifest",
            assignment.id
        );
    }
    Ok(())
}

pub(super) fn validate_assignment_metadata(
    assignments: &AssignmentMetadata,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    if metadata.shard_manifest.is_some() {
        ensure!(
            assignments.source_inputs.is_empty() && assignments.executors.is_empty(),
            "exploration shards require local managed worktrees and repository snapshot targets"
        );
    }
    Ok(())
}

#[inline(never)]
pub(super) fn validate_launch(
    repo: &Path,
    metadata: &SupervisorPlanMetadata,
    options: &SupervisorRunOptions,
    verified: bool,
) -> Result<()> {
    let Some(manifest) = &metadata.shard_manifest else {
        return Ok(());
    };
    ensure!(
        verified && cfg!(target_os = "linux") && options.runtime == SupervisorRuntime::Codex,
        "sharded exploration requires the verified Linux Codex runtime"
    );
    ensure!(
        !options.allow_dirty_primary
            && primary_base_snapshot_request(repo, &options.run_id).is_none(),
        "sharded exploration requires a clean repository without a captured primary snapshot"
    );
    manifest.verify(repo)?;
    ensure!(current_head_oid(repo)?.to_string() == manifest.snapshot_oid,
        "repository HEAD differs from the exploration snapshot; check out the pinned commit or regenerate the plan");
    let limits = metadata
        .run_budget
        .limits
        .strictest(options.budget_overrides)?;
    ensure!(
        limits
            .hard_tokens
            .is_some_and(|limit| limit >= token_reservation(manifest.shard_count)),
        "effective run budget cannot reserve every exploration shard and its review lenses"
    );
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedShardManifest {
    run_id: RunId,
    manifest: Box<ShardManifest>,
    hmac_sha256: crate::artifacts::state_auth::AuthenticationTag,
}

impl AuthenticatedShardManifest {
    fn new(
        auth: &crate::artifacts::state_auth::RepositoryAuthenticator,
        run_id: &RunId,
        manifest: &ShardManifest,
    ) -> Result<Self> {
        let payload = serde_json::to_vec(&(run_id, manifest))?;
        Ok(Self {
            run_id: run_id.clone(),
            manifest: Box::new(manifest.clone()),
            hmac_sha256: auth.sign(MANIFEST_DOMAIN, &payload)?,
        })
    }

    fn verify(&self, auth: &crate::artifacts::state_auth::RepositoryAuthenticator) -> Result<()> {
        self.manifest.validate_digest()?;
        let payload = serde_json::to_vec(&(&self.run_id, &self.manifest))?;
        auth.verify_tag(MANIFEST_DOMAIN, &payload, &self.hmac_sha256)
    }
}

#[inline(never)]
pub(super) fn write_authenticated_manifest(
    repo: &Path,
    writer: &mut ArtifactRunWriter,
    run_id: &RunId,
    manifest: Option<&ShardManifest>,
) -> Result<()> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let auth = crate::artifacts::repository_authenticator_key_only(repo)?;
    let receipt = AuthenticatedShardManifest::new(&auth, run_id, manifest)?;
    write_artifact_json(
        writer,
        Path::new(MANIFEST_PATH),
        &receipt,
        MAX_SUPERVISOR_REPORT_BYTES,
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    Ok(())
}

pub(super) fn verify_completed_coverage(
    repo: &Path,
    reader: &ArtifactRunReader,
    report: &SupervisorFinalReport,
) -> Result<()> {
    let path = Path::new(MANIFEST_PATH);
    let has_manifest = reader
        .finalization()
        .files
        .iter()
        .any(|file| file.path == path);
    verify_coverage(report, has_manifest, || {
        let bytes = reader.read(path)?;
        ensure!(
            bytes.len() <= MAX_SUPERVISOR_REPORT_BYTES,
            "exploration manifest exceeds artifact size limit"
        );
        verify_manifest_receipt(repo, &bytes, &report.run_id)
    })
}

fn verify_coverage(
    report: &SupervisorFinalReport,
    has_manifest: bool,
    read_manifest: impl FnOnce() -> Result<Box<ShardManifest>>,
) -> Result<()> {
    let Some(coverage) = &report.shard_coverage else {
        ensure!(
            !has_manifest,
            "finalized exploration report omitted shard coverage"
        );
        return Ok(());
    };
    let manifest = read_manifest()?;
    let complete = coverage
        .shards
        .iter()
        .all(|shard| shard.status == ShardStatus::Accepted);
    ensure!(
        coverage.manifest_sha256 == manifest.sha256
            && coverage.snapshot_oid == manifest.snapshot_oid
            && coverage.shards.len() == manifest.shard_count
            && coverage
                .shards
                .iter()
                .zip(&manifest.shards)
                .all(|(record, shard)| record.id == shard.id && record.paths == shard.paths())
            && coverage.complete == complete
            && (complete || (!report.success && coverage.findings.is_empty())),
        "finalized exploration coverage does not match its authenticated manifest"
    );
    Ok(())
}

#[inline(never)]
pub(super) fn read_paused_manifest(
    repo: &Path,
    writer: &ArtifactRunWriter,
    plan: &SupervisorPlan,
    report: &SupervisorFinalReport,
) -> Result<Option<Box<ShardManifest>>> {
    let bytes = writer
        .read_optional_authenticated(Path::new(MANIFEST_PATH), MAX_SUPERVISOR_REPORT_BYTES)?;
    let Some(bytes) = bytes else {
        ensure!(
            report.shard_coverage.is_none() && !plan.assignments.iter().any(is_shard),
            "paused exploration run omitted its authenticated shard manifest"
        );
        return Ok(None);
    };
    verify_manifest_receipt(repo, &bytes, &report.run_id).map(Some)
}

fn verify_manifest_receipt(
    repo: &Path,
    bytes: &[u8],
    run_id: &RunId,
) -> Result<Box<ShardManifest>> {
    let receipt: AuthenticatedShardManifest =
        serde_json::from_slice(bytes).context("invalid authenticated exploration manifest")?;
    let auth = crate::artifacts::repository_authenticator_key_only(repo)?;
    receipt.verify(&auth)?;
    ensure!(
        receipt.run_id == *run_id,
        "authenticated exploration manifest belongs to a different run"
    );
    Ok(receipt.manifest)
}

pub(super) fn is_shard(assignment: &OrchestratorAssignment) -> bool {
    assignment
        .id
        .strip_prefix(ASSIGNMENT_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == 24
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

pub(super) fn snapshot(assignment: &OrchestratorAssignment) -> Option<&str> {
    if !is_shard(assignment) {
        return None;
    }
    assignment.notes.as_deref()?.strip_prefix(SNAPSHOT_NOTE)
}

#[inline(never)]
pub(super) fn verify_prepared_head(assignment: &OrchestratorAssignment, head: Oid) -> Result<()> {
    if let Some(snapshot) = snapshot(assignment) {
        ensure!(
            head.to_string() == snapshot,
            "exploration worktree HEAD differs from the pinned shard snapshot"
        );
    }
    Ok(())
}

#[inline(never)]
pub(super) fn verify_launch_head(
    assignment: &OrchestratorAssignment,
    worktree: &Path,
) -> Result<()> {
    if let Some(snapshot) = snapshot(assignment) {
        ensure!(
            current_head_oid(worktree)?.to_string() == snapshot,
            "exploration worktree changed HEAD before launch"
        );
    }
    Ok(())
}

pub(super) fn inspection_command(snapshot: &str, path: &Path) -> String {
    let object = format!("{snapshot}:{}", path.to_string_lossy());
    format!(
        "git --no-replace-objects cat-file blob '{}'",
        object.replace('\'', "'\"'\"'")
    )
}

pub(super) fn read_instructions(assignment: &OrchestratorAssignment) -> Result<String> {
    let snapshot = snapshot(assignment).context("exploration shard lacks its pinned snapshot")?;
    let commands = assignment
        .assigned_paths
        .iter()
        .map(|path| inspection_command(snapshot, path))
        .collect::<Vec<_>>();
    Ok(format!(
        "Run each literal inspection command separately from the Worktree and inspect its output. Cite findings only with exact assigned repo-relative paths. Commands: {}\n",
        serde_json::to_string(&commands)?
    ))
}

pub(super) fn verify_inspection(
    assignment: &OrchestratorAssignment,
    report: &OrchestratorReviewReport,
    worktree: &Path,
    head: &Oid,
) -> Result<()> {
    ensure!(
        snapshot(assignment) == Some(head.to_string().as_str()),
        "exploration shard executed against a different Git snapshot"
    );
    ensure!(
        report.assigned_paths == assignment.assigned_paths
            && report.semantic_symbols == assignment.semantic_symbols
            && report.semantic_modules.is_empty()
            && report.files_changed.is_empty()
            && report.field_guide_entries.is_empty()
            && report.escalation_proposals.is_empty(),
        "exploration report must cover its exact files and declare zero changes"
    );
    let snapshot = snapshot(assignment).context("exploration shard lacks its pinned snapshot")?;
    for path in &assignment.assigned_paths {
        let command = inspection_command(snapshot, path);
        ensure!(
            report.commands_run.iter().any(|observed| {
                observed.command == [command.as_str()]
                    && observed.cwd == worktree
                    && observed.status == ReviewStatus::Succeeded
                    && observed.exit_code == Some(0)
            }),
            "exploration shard is missing an observed exact read of {}",
            path.display()
        );
    }
    for finding in &report.findings {
        normalize_finding(finding, &assignment.assigned_paths)?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardCoverage {
    pub manifest_sha256: String,
    pub snapshot_oid: String,
    pub complete: bool,
    pub shards: Vec<ShardCompletion>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardCompletion {
    pub id: String,
    #[serde(serialize_with = "serialize_paths")]
    pub paths: Vec<PathBuf>,
    pub status: ShardStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardStatus {
    Unexecuted,
    Incomplete,
    Rejected,
    Accepted,
}

#[inline(never)]
pub(super) fn record_shard_coverage(
    manifest: Option<&crate::sharding::ShardManifest>,
    slot: &mut Option<Box<ShardCoverage>>,
    reports: &[OrchestratorReviewReport],
    inspections: &BTreeMap<String, SupervisorCandidateInspection>,
    findings: &mut Vec<Finding>,
    success: &mut bool,
) {
    let Some(manifest) = manifest else {
        return;
    };
    let coverage = reduce(manifest, reports, inspections);
    if !coverage.complete {
        *success = false;
        findings.push(Finding {
            severity: FindingSeverity::Error,
            message: "sharded exploration did not establish complete accepted coverage; inspect shard_coverage".to_owned(),
            paths: Vec::new(),
        });
    }
    *slot = Some(Box::new(coverage));
}

fn normalize_finding(finding: &Finding, scope: &[PathBuf]) -> Result<Finding> {
    let message = finding.message.trim();
    ensure!(
        !message.is_empty() && message.len() <= 8192,
        "invalid exploration finding message"
    );
    let paths = normalize_paths(finding.paths.clone())?;
    ensure!(
        paths.iter().all(|path| scope.contains(path)),
        "exploration finding cites a path outside its shard"
    );
    Ok(Finding {
        severity: finding.severity,
        message: message.into(),
        paths,
    })
}

pub(super) fn reduce(
    manifest: &ShardManifest,
    reports: &[OrchestratorReviewReport],
    inspections: &BTreeMap<String, SupervisorCandidateInspection>,
) -> ShardCoverage {
    let mut findings = BTreeMap::new();
    let mut shards = Vec::with_capacity(manifest.shard_count);
    for shard in &manifest.shards {
        let paths = shard.paths();
        let matching = reports
            .iter()
            .filter(|report| report.id == shard.id)
            .collect::<Vec<_>>();
        let status = match matching.as_slice() {
            [] => ShardStatus::Unexecuted,
            [report] if report_failed(*report) => ShardStatus::Rejected,
            [report]
                if report
                    .review_lens_aggregate
                    .as_ref()
                    .is_some_and(|aggregate| {
                        aggregate.decision != ReviewAggregationDecision::Accept
                    }) =>
            {
                ShardStatus::Rejected
            }
            [report]
                if report.role == manifest.goal.role.agent_role()
                    && report.review_lens_aggregate.is_some()
                    && report.assigned_paths == paths
                    && report.semantic_symbols == shard.symbols()
                    && report.files_changed.is_empty()
                    && inspections.get(&shard.id).is_some_and(|inspection| {
                        inspection.changed_paths.is_empty()
                            && inspection.binding.agent_id == shard.id
                            && [
                                &inspection.binding.agent_head,
                                &inspection.binding.primary_head,
                                &inspection.binding.merge_base,
                            ]
                            .iter()
                            .all(|oid| oid.as_deref() == Some(manifest.snapshot_oid.as_str()))
                    }) =>
            {
                let normalized = report
                    .findings
                    .iter()
                    .map(|finding| normalize_finding(finding, &paths))
                    .collect::<Result<Vec<_>>>();
                match normalized {
                    Ok(normalized) => {
                        for finding in normalized {
                            let severity = match finding.severity {
                                FindingSeverity::Info => 0,
                                FindingSeverity::Warning => 1,
                                FindingSeverity::Error => 2,
                            };
                            findings.insert(
                                (severity, finding.paths.clone(), finding.message.clone()),
                                finding,
                            );
                        }
                        ShardStatus::Accepted
                    }
                    Err(_) => ShardStatus::Rejected,
                }
            }
            _ => ShardStatus::Incomplete,
        };
        shards.push(ShardCompletion {
            id: shard.id.clone(),
            paths,
            status,
        });
    }
    let complete = shards
        .iter()
        .all(|shard| shard.status == ShardStatus::Accepted);
    ShardCoverage {
        manifest_sha256: manifest.sha256.clone(),
        snapshot_oid: manifest.snapshot_oid.clone(),
        complete,
        shards,
        findings: if complete {
            findings.into_values().collect()
        } else {
            Vec::new()
        },
    }
}

#[inline(never)]
pub(super) fn auditor_report_shape_is_valid(contents: Option<&[u8]>, path: &Path) -> bool {
    read_auditor_report(contents, path).is_ok()
}

pub(super) fn read_shard_auditor_report(
    assignment: &OrchestratorAssignment,
    contents: Option<&[u8]>,
    display_path: &Path,
) -> Result<ParsedReport<OrchestratorReviewReport>> {
    let parsed = read_auditor_report(contents, display_path)?;
    let report = parsed.report;
    ensure!(
        report.role == AgentRole::Auditor
            && report.read_only
            && report.no_further_delegation == Some(true)
            && report.reviewed_worker_ids.is_empty()
            && report.escalation_proposals.is_empty(),
        "exploration auditor must attest read-only execution and no delegation"
    );
    Ok(ParsedReport {
        report: OrchestratorReviewReport {
            id: report.id,
            role: report.role,
            assigned_paths: report.reviewed_paths,
            semantic_symbols: assignment.semantic_symbols.clone(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: report.commands_run,
            environment_failures: report.environment_failures,
            files_changed: Vec::new(),
            validation_results: report.validation_results,
            findings: report.findings,
            escalation_proposals: Vec::new(),
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: report.accepted,
            rejected: report.rejected,
            status: report.status,
            remaining_risk: report.remaining_risk,
            next_safe_action: report.next_safe_action,
        },
        recovered: parsed.recovered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{merge::CandidateValidationBinding, sharding::tests::fixture};

    fn goal(role: AgentRole) -> String {
        json!({
            "kind": "sharded_exploration",
            "task": "Inventory cross-file references",
            "role": role,
            "max_lines_per_shard": 1,
        })
        .to_string()
    }

    #[test]
    fn sharded_goal_lowers_to_parallel_read_only_schedule() -> Result<()> {
        let (repo, oid) = fixture(&[("a.txt", "a"), ("b.txt", "b")])?;
        for role in [AgentRole::Researcher, AgentRole::Auditor] {
            let goal = goal(role);
            let (plan, document) =
                super::super::plan_api::supervisor_plan_and_document_from_goal_spec(
                    repo.path(),
                    "",
                    &goal,
                )?;
            assert_eq!(plan.assignments.len(), 2);
            let contents = serde_json::to_string(&document.into_value())?;
            let loaded = super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
                &contents,
                Some(repo.path()),
            )?;
            let outcomes = [None, None];
            let schedule = &loaded.plan_metadata.assignment_schedule;
            let pending = BTreeSet::from([0, 1]);
            assert_eq!(
                super::super::scheduler::select_ready_nonoverlapping_assignment(
                    &pending,
                    schedule,
                    &outcomes,
                    &loaded.plan,
                    std::iter::empty(),
                )?,
                Some(0)
            );
            assert_eq!(
                super::super::scheduler::select_ready_nonoverlapping_assignment(
                    &BTreeSet::from([1]),
                    schedule,
                    &outcomes,
                    &loaded.plan,
                    std::iter::once(0),
                )?,
                Some(1)
            );
            let manifest = loaded.plan_metadata.shard_manifest.context("manifest")?;
            assert_eq!(manifest.snapshot_oid, oid);
            for (assignment, entry) in loaded
                .plan
                .assignments
                .iter()
                .zip(loaded.plan_metadata.assignment_schedule)
            {
                assert_eq!(assignment.role, role);
                assert!(assignment.effective_role_category().is_read_only());
                assert!(assignment.worker_assignments.is_empty());
                assert!(entry.parent_assignment_id.is_none());
                assert_eq!(entry.depth, MIN_SUPERVISOR_DEPTH);
            }
            assert!(
                !super::super::plan_validation::plan_has_writable_worker_or_assignment(
                    &loaded.plan
                )
            );
            let mut tampered: Value = serde_json::from_str(&contents)?;
            tampered["assignments"][0]["assigned_paths"] = json!(["unbound.txt"]);
            assert!(
                super::super::plan_api::parse_supervisor_plan_with_consultant(
                    &serde_json::to_string(&tampered)?,
                )
                .is_err()
            );
            tampered
                .as_object_mut()
                .context("plan")?
                .remove("shard_manifest");
            assert!(
                super::super::plan_api::parse_supervisor_plan_with_consultant(
                    &serde_json::to_string(&tampered)?,
                )
                .is_err()
            );
        }
        Ok(())
    }

    fn result(id: &str, paths: &[PathBuf], findings: &[Value]) -> Result<OrchestratorReviewReport> {
        Ok(serde_json::from_value(json!({
            "id": id, "role": "researcher", "assigned_paths": paths,
            "accepted": true, "rejected": false, "status": "succeeded", "findings": findings,
            "review_lens_aggregate": {
                "version": 1, "policy": ReviewAggregationPolicy::default(),
                "decision": "accept", "required_accepts": 3, "validated_accepts": 3,
                "rejected_lenses": 0, "procedural_failures": 0,
                "required_coverage": {"worker_ids": [], "paths": paths},
                "lens_verdicts": [],
            },
        }))?)
    }

    fn inspections(manifest: &ShardManifest) -> BTreeMap<String, SupervisorCandidateInspection> {
        manifest
            .shards
            .iter()
            .map(|shard| {
                let oid = &manifest.snapshot_oid;
                (
                    shard.id.clone(),
                    SupervisorCandidateInspection {
                        changed_paths: Vec::new(),
                        binding: CandidateValidationBinding {
                            version: 1,
                            agent_id: shard.id.clone(),
                            primary_head: Some(oid.clone()),
                            agent_head: Some(oid.clone()),
                            merge_base: Some(oid.clone()),
                            diff_oid: oid.clone(),
                        },
                    },
                )
            })
            .collect()
    }

    #[test]
    fn sharded_reduce_withholds_findings_until_all_shards_are_accepted() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a"), ("b.txt", "b")])?;
        let manifest = crate::sharding::preview(repo.path(), &goal(AgentRole::Researcher))?;
        let [a, b] = manifest.shards.as_slice() else {
            bail!("expected two shards")
        };
        let first = result(
            &a.id,
            &a.paths(),
            &[
                json!({"severity":"warning", "message":" reference ", "paths":["./a.txt","a.txt"]}),
                json!({"severity":"warning", "message":"reference", "paths":["a.txt"]}),
            ],
        )?;
        let second = result(
            &b.id,
            &b.paths(),
            &[json!({"severity":"info", "message":"inventory", "paths":["b.txt"]})],
        )?;
        let inspections = inspections(&manifest);

        let incomplete = reduce(&manifest, std::slice::from_ref(&first), &inspections);
        assert!(!incomplete.complete);
        assert!(incomplete.findings.is_empty());
        assert_eq!(incomplete.shards[1].status, ShardStatus::Unexecuted);

        let complete = reduce(&manifest, &[first.clone(), second.clone()], &inspections);
        assert!(complete.complete);
        assert_eq!(complete.findings.len(), 2);
        assert_eq!(complete.findings[0].message, "inventory");
        assert_eq!(complete.findings[1].paths, [PathBuf::from("a.txt")]);
        assert_eq!(
            complete,
            reduce(&manifest, &[second.clone(), first.clone()], &inspections)
        );

        let mut wrong = second;
        wrong.findings[0].paths = vec![PathBuf::from("elsewhere")];
        let rejected = reduce(&manifest, &[first, wrong], &inspections);
        assert_eq!(rejected.shards[1].status, ShardStatus::Rejected);
        assert!(rejected.findings.is_empty());
        Ok(())
    }

    #[test]
    fn sharded_record_coverage_fails_incomplete_runs() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let manifest = crate::sharding::preview(repo.path(), &goal(AgentRole::Researcher))?;
        let shard = &manifest.shards[0];
        let accepted = result(&shard.id, &shard.paths(), &[])?;
        let mut rejected = accepted.clone();
        rejected
            .review_lens_aggregate
            .as_mut()
            .context("review aggregate")?
            .decision = ReviewAggregationDecision::Reject;
        let mut missing_aggregate = accepted.clone();
        missing_aggregate.review_lens_aggregate = None;
        let inspections = inspections(&manifest);
        let empty = BTreeMap::new();
        for (reports, inspections, status) in [
            (&[][..], &inspections, ShardStatus::Unexecuted),
            (
                std::slice::from_ref(&accepted),
                &empty,
                ShardStatus::Incomplete,
            ),
            (
                std::slice::from_ref(&missing_aggregate),
                &inspections,
                ShardStatus::Incomplete,
            ),
            (
                std::slice::from_ref(&rejected),
                &inspections,
                ShardStatus::Rejected,
            ),
        ] {
            let mut success = true;
            let mut coverage = None;
            let mut findings = Vec::new();
            record_shard_coverage(
                Some(&manifest),
                &mut coverage,
                reports,
                inspections,
                &mut findings,
                &mut success,
            );
            let coverage = coverage.context("coverage")?;
            assert!(!success);
            assert!(!coverage.complete);
            assert_eq!(coverage.shards[0].status, status);
            assert!(coverage.findings.is_empty());
            assert_eq!(findings[0].severity, FindingSeverity::Error);
        }
        Ok(())
    }

    #[test]
    fn sharded_paused_rejection_recomputes_coverage_and_fails_incomplete_runs() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let request =
            planning::parse_sharded_goal(&goal(AgentRole::Researcher))?.context("goal")?;
        let loaded = lower(repo.path(), request, None)?;
        let manifest = loaded.plan_metadata.shard_manifest.context("manifest")?;
        let run_id = RunId::new("exploration-paused-rejection")?;
        let mut report = super::super::tests::artifact_test_final_report(&run_id);
        #[cfg(target_os = "linux")]
        let manifest = {
            crate::artifacts::repository_auth_writer(repo.path())?.into_authenticator()?;
            let mut writer = ArtifactRunWriter::reserve(
                repo.path(),
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "test",
            )?;
            write_authenticated_manifest(repo.path(), &mut writer, &run_id, Some(&manifest))?;
            let binding = writer.resume_binding()?;
            drop(writer);
            let writer = ArtifactRunWriter::reopen_unfinalized(repo.path(), &binding)?;
            read_paused_manifest(repo.path(), &writer, &loaded.plan, &report)?
                .context("restored manifest")?
        };
        let shard = &manifest.shards[0];
        report
            .orchestrator_reports
            .push(result(&shard.id, &shard.paths(), &[])?);
        for (inspections, expected) in [(inspections(&manifest), true), (BTreeMap::new(), false)] {
            report.run_lifecycle = SupervisorRunLifecycle::Resumable;
            super::super::scheduler::apply_paused_rejection_outcome(
                Some(&manifest),
                &mut report,
                &loaded.plan,
                SupervisorExecutionRuntime::NonpublishableSimulation,
                &inspections,
            );
            assert_eq!(report.success, expected);
            assert_eq!(report.rejected, !expected);
            assert_eq!(report.run_lifecycle, SupervisorRunLifecycle::Finalized);
            let coverage = report.shard_coverage.as_ref().context("coverage")?;
            assert_eq!(coverage.complete, expected);
            assert_eq!(coverage.manifest_sha256, manifest.sha256);
        }
        Ok(())
    }

    fn finalized_report(manifest: &ShardManifest, run_id: RunId) -> Result<SupervisorFinalReport> {
        let shard = &manifest.shards[0];
        let coverage = reduce(
            manifest,
            &[result(&shard.id, &shard.paths(), &[])?],
            &inspections(manifest),
        );
        assert!(coverage.complete);
        let mut report: SupervisorFinalReport = serde_json::from_str(include_str!(
            "../../tests/fixtures/schemas/supervisor-final-report-v1.valid.json"
        ))?;
        report.run_dir = RunArtifactFamily::Supervise
            .run_root()
            .join(run_id.as_str());
        report.run_id = run_id;
        report.assigned_paths = manifest
            .shards
            .iter()
            .flat_map(|shard| shard.paths())
            .collect();
        report.shard_coverage = Some(Box::new(coverage));
        Ok(report)
    }

    fn assert_coverage_checks(
        report: &SupervisorFinalReport,
        verify: impl Fn(&SupervisorFinalReport) -> Result<()>,
    ) -> Result<()> {
        verify(report)?;
        let mut missing = report.clone();
        missing.shard_coverage = None;
        let error = verify(&missing).unwrap_err();
        assert!(error.to_string().contains("omitted shard coverage"));
        let mut tampered = report.clone();
        tampered.shard_coverage.as_mut().context("coverage")?.shards[0].paths =
            vec![PathBuf::from("other.txt")];
        let error = verify(&tampered).unwrap_err();
        assert!(error
            .to_string()
            .contains("does not match its authenticated manifest"));

        Ok(())
    }

    #[test]
    fn sharded_finalized_coverage_and_report_schemas_fail_closed() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let manifest = crate::sharding::preview(repo.path(), &goal(AgentRole::Researcher))?;
        let report = finalized_report(&manifest, RunId::new("exploration-finalized-coverage")?)?;
        assert_coverage_checks(&report, |report| {
            verify_coverage(report, true, || Ok(Box::new(manifest.clone())))
        })?;
        let contents = super::super::schema_artifacts::encode_final_report(&report)?;
        let collect = super::super::plan_api::SupervisorCollectReport::finalized(
            serde_json::from_slice(&contents)?,
        );
        assert_eq!(collect.shard_coverage, report.shard_coverage);
        for (tracked, instance) in [
            (
                include_str!("../../../../schemas/supervisor-final-report-v1.schema.json"),
                serde_json::from_slice(&contents)?,
            ),
            (
                include_str!("../../../../schemas/supervisor-collect-report-v1.schema.json"),
                serde_json::to_value(collect)?,
            ),
        ] {
            let schema: Value = serde_json::from_str(tracked)?;
            let id = schema["$id"].as_str().context("schema id")?.to_owned();
            let mut compiler = boon::Compiler::new();
            compiler
                .add_resource(&id, schema)
                .expect("register report schema");
            let mut schemas = boon::Schemas::new();
            let index = compiler
                .compile(&id, &mut schemas)
                .expect("compile report schema");
            schemas
                .validate(&instance, index)
                .expect("serialized shard coverage validates");
            let mut inconsistent = instance;
            inconsistent["shard_coverage"]["complete"] = json!(false);
            inconsistent["shard_coverage"]["shards"][0]["status"] = json!("incomplete");
            assert!(schemas.validate(&inconsistent, index).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sharded_finalized_artifacts_require_authenticated_coverage() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let manifest = crate::sharding::preview(repo.path(), &goal(AgentRole::Researcher))?;
        let run_id = RunId::new("exploration-finalized-artifact")?;
        let family = RunArtifactFamily::Supervise;
        let auth = crate::artifacts::repository_auth_writer(repo.path())?.into_authenticator()?;
        let mut writer = ArtifactRunWriter::reserve(repo.path(), family, run_id.clone(), "test")?;
        write_authenticated_manifest(repo.path(), &mut writer, &run_id, Some(&manifest))?;
        let report = finalized_report(&manifest, run_id.clone())?;
        super::super::schema_artifacts::write_final_report(&mut writer, &report)?;
        let report_path = family.final_report_relative_path();
        writer.finalize(&report_path, false)?;
        let reader = ArtifactRunReader::open(repo.path(), family, &run_id)?;
        let persisted = super::super::schema_artifacts::read_supervisor_final_report(&reader)?;
        assert_coverage_checks(&persisted, |report| {
            verify_completed_coverage(repo.path(), &reader, report)
        })?;
        let collect = super::super::plan_api::collect_supervisor_run(repo.path(), run_id)?;
        assert_eq!(collect.shard_coverage, report.shard_coverage);

        let run_id = RunId::new("exploration-tampered-manifest")?;
        let mut receipt = AuthenticatedShardManifest::new(&auth, &run_id, &manifest)?;
        let mut changed_goal = manifest.goal.clone();
        changed_goal.task.push_str(" with changed intent");
        *receipt.manifest = planning::enumerate_exploration_shards(repo.path(), changed_goal)?;
        receipt.manifest.validate_digest()?;
        let mut writer = ArtifactRunWriter::reserve(repo.path(), family, run_id.clone(), "test")?;
        write_artifact_json(
            &mut writer,
            Path::new(MANIFEST_PATH),
            &receipt,
            MAX_SUPERVISOR_REPORT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        let report = finalized_report(&manifest, run_id.clone())?;
        super::super::schema_artifacts::write_final_report(&mut writer, &report)?;
        writer.finalize(&report_path, false)?;
        let reader = ArtifactRunReader::open(repo.path(), family, &run_id)?;
        assert!(verify_completed_coverage(repo.path(), &reader, &report).is_err());
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sharded_manifest_repository_signature_rejects_changed_run_or_payload() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let manifest = crate::sharding::preview(repo.path(), &goal(AgentRole::Researcher))?;
        #[cfg(target_os = "linux")]
        let auth = crate::artifacts::repository_auth_writer(repo.path())?.into_authenticator()?;
        #[cfg(target_os = "macos")]
        let auth = {
            use crate::artifacts::state_auth::{
                authentication_key_file_name, authentication_key_length, RepositoryAuthenticator,
            };
            use std::{io::Write, os::unix::fs::OpenOptionsExt};

            // Key bootstrap is Linux-only. Use a private key fixture with the
            // same authenticator and receipt implementation on macOS.
            let state = repo.path().join("fixture-state");
            fs::create_dir(&state)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(state.join(authentication_key_file_name()))?
                .write_all(&vec![0x42; authentication_key_length()])?;
            RepositoryAuthenticator::open_migration_root(&repo.path().join(".git"), &state)?
        };
        let run_id = RunId::new("exploration-signature")?;
        let mut receipt = AuthenticatedShardManifest::new(&auth, &run_id, &manifest)?;
        receipt.verify(&auth)?;
        receipt.run_id = RunId::new("another-run")?;
        assert!(receipt.verify(&auth).is_err());
        receipt.run_id = run_id;
        let mut changed_goal = manifest.goal;
        changed_goal.task.push_str(" with changed intent");
        *receipt.manifest = planning::enumerate_exploration_shards(repo.path(), changed_goal)?;
        receipt.manifest.validate_digest()?;
        assert!(receipt.verify(&auth).is_err());
        Ok(())
    }

    #[test]
    fn sharded_auditor_report_requires_explicit_read_only_and_no_delegation() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a")])?;
        let request = planning::parse_sharded_goal(&goal(AgentRole::Auditor))?.context("goal")?;
        let lowered = lower(repo.path(), request, None)?;
        let assignment = &lowered.plan.assignments[0];
        let mut raw = json!({
            "id": assignment.id,
            "role": "auditor",
            "read_only": true,
            "no_further_delegation": true,
            "reviewed_paths": ["a.txt"],
            "findings": [],
            "status": "succeeded",
            "accepted": true,
            "rejected": false
        });
        let parse = |raw: &Value| {
            read_shard_auditor_report(
                assignment,
                Some(raw.to_string().as_bytes()),
                Path::new("report.json"),
            )
        };
        assert_eq!(
            parse(&raw)?.report.assigned_paths,
            assignment.assigned_paths
        );
        raw["no_further_delegation"] = json!(false);
        assert!(parse(&raw).is_err());
        raw["no_further_delegation"] = json!(true);
        raw["read_only"] = json!(false);
        assert!(parse(&raw).is_err());
        Ok(())
    }

    #[test]
    fn sharded_read_custody_rejects_missing_path_and_wrong_head() -> Result<()> {
        let (repo, oid) = fixture(&[("a.txt", "a")])?;
        let request =
            planning::parse_sharded_goal(&goal(AgentRole::Researcher))?.context("goal")?;
        let loaded = lower(repo.path(), request, None)?;
        let [assignment] = loaded.plan.assignments.as_slice() else {
            bail!("expected one assignment")
        };
        let mut report = result(&assignment.id, &assignment.assigned_paths, &[])?;
        let head = Oid::from_str(&oid)?;
        assert!(verify_inspection(assignment, &report, repo.path(), &head).is_err());
        report.commands_run.push(serde_json::from_value(json!({
            "command": [inspection_command(&oid, Path::new("a.txt"))],
            "cwd": repo.path(), "status":"succeeded", "exit_code":0,
            "timeout_seconds":0, "duration_ms":0, "timed_out":false
        }))?);
        verify_inspection(assignment, &report, repo.path(), &head)?;
        assert!(verify_inspection(
            assignment,
            &report,
            repo.path(),
            &Oid::from_bytes(&[0; 20])?
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn sharded_peer_advisory_is_opt_in_by_default_and_validates_role_and_limits() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "a"), ("b.txt", "b")])?;

        // Default (opt-out): peer_advisory_sharing is false and peer_advisory_wave is None.
        let default_request =
            planning::parse_sharded_goal(&goal(AgentRole::Researcher))?.context("goal")?;
        let default_loaded = lower(repo.path(), default_request, None)?;
        assert!(peer_advisory_wave(&default_loaded.plan_metadata).is_none());

        // Auditor shards cannot enable opt-in peer advisory sharing.
        let auditor_opt_in = json!({
            "kind": "sharded_exploration",
            "task": "Audit files",
            "role": "auditor",
            "max_lines_per_shard": 1,
            "peer_advisory_sharing": true
        })
        .to_string();
        let auditor_request = planning::parse_sharded_goal(&auditor_opt_in)?.context("goal")?;
        assert!(lower(repo.path(), auditor_request, None).is_err());

        // Providing peer_advisory_limits while peer_advisory_sharing is false fails closed.
        let orphaned_limits = json!({
            "kind": "sharded_exploration",
            "task": "Research files",
            "role": "researcher",
            "max_lines_per_shard": 1,
            "peer_advisory_limits": crate::messaging::PeerAdvisoryLimits::default()
        })
        .to_string();
        let orphaned_request = planning::parse_sharded_goal(&orphaned_limits)?.context("goal")?;
        assert!(lower(repo.path(), orphaned_request, None).is_err());

        // Opt-in researcher goal lowers cleanly and produces a deterministic wave config.
        let tight_limits = crate::messaging::PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 4,
            max_unread_batch_messages: 2,
            ..crate::messaging::PeerAdvisoryLimits::default()
        };
        let researcher_opt_in = json!({
            "kind": "sharded_exploration",
            "task": "Inventory cross-file references with peer sharing",
            "role": "researcher",
            "max_lines_per_shard": 1,
            "peer_advisory_sharing": true,
            "peer_advisory_limits": tight_limits
        })
        .to_string();
        let opt_in_request = planning::parse_sharded_goal(&researcher_opt_in)?.context("goal")?;
        let opt_in_loaded = lower(repo.path(), opt_in_request, None)?;
        let wave = peer_advisory_wave(&opt_in_loaded.plan_metadata)
            .context("opt-in researcher wave must be active")?;
        assert_eq!(wave.shard_ids.len(), 2);
        assert_eq!(wave.limits, tight_limits);
        assert!(wave.logical_channel.starts_with("peer-advisory/explore-"));
        assert_eq!(wave.coordinator_id, SUPERVISOR_PEER_ADVISORY_COORDINATOR_ID);
        Ok(())
    }

    #[test]
    fn sharded_peer_advisory_wiring_provisions_bounds_exchanges_and_reports_health() -> Result<()> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        fn exchange_loopback(endpoint: &str, bearer: &str, request: Value) -> Result<Value> {
            let mut stream = TcpStream::connect(endpoint)?;
            let wire = json!({
                "bearer": bearer,
                "request": request,
            });
            writeln!(stream, "{wire}")?;
            stream.flush()?;
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line)?;
            Ok(serde_json::from_str(&line)?)
        }

        let (repo, _) = fixture(&[("a.txt", "a"), ("b.txt", "b")])?;
        let tight_limits = crate::messaging::PeerAdvisoryLimits {
            max_messages_per_lane: 1,
            max_messages_per_run: 3,
            max_unread_batch_messages: 2,
            ..crate::messaging::PeerAdvisoryLimits::default()
        };

        // 1. Default (opt-out) sharded run leaves peer-advisory disabled.
        let default_req =
            planning::parse_sharded_goal(&goal(AgentRole::Researcher))?.context("goal")?;
        let default_loaded = lower(repo.path(), default_req, None)?;
        let default_run_id = RunId::new("sharded-peer-opt-out")?;
        let mut default_writer = ArtifactRunWriter::reserve(
            repo.path(),
            RunArtifactFamily::Supervise,
            default_run_id.clone(),
            "test-opt-out",
        )?;
        let default_dir = default_writer.run_dir().to_path_buf();
        super::messaging_bridge::register_in_memory_test_session(
            &default_dir,
            &default_loaded.plan,
            &default_loaded.plan_metadata,
        )?;
        let mut default_journal = Some(
            crate::orchestration_event::OrchestrationEventJournal::with_root_parent(
                "test-repo-peer-advisory".to_string(),
                default_run_id.as_str(),
                None,
            ),
        );
        assert!(
            provision_peer_advisory_wave(
                &default_dir,
                &default_loaded.plan_metadata,
                default_run_id.as_str(),
                &mut default_journal,
                &mut default_writer,
            )?
            .is_none(),
            "opt-out default must not provision a peer-advisory channel"
        );
        assert!(start_scoped_shard_peer_advisory_messaging(
            &default_dir,
            default_run_id.as_str(),
            &default_loaded.plan.assignments[0],
        )?
        .is_none());

        // 2. Opt-in sharded run provisions scoped channel, delivers bindings to both researcher
        //    shards, enforces bounds, feeds chatter pressure into SwarmHealthCircuitBreaker, and
        //    records peer-advisory journal + reporting summary.
        let opt_in_goal = json!({
            "kind": "sharded_exploration",
            "task": "Research cross-file links",
            "role": "researcher",
            "max_lines_per_shard": 1,
            "peer_advisory_sharing": true,
            "peer_advisory_limits": tight_limits
        })
        .to_string();
        let opt_in_req = planning::parse_sharded_goal(&opt_in_goal)?.context("goal")?;
        let loaded = lower(repo.path(), opt_in_req, None)?;
        let run_id = RunId::new("sharded-peer-opt-in")?;
        let mut writer = ArtifactRunWriter::reserve(
            repo.path(),
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "test-opt-in",
        )?;
        let run_dir = writer.run_dir().to_path_buf();
        super::messaging_bridge::register_in_memory_test_session(
            &run_dir,
            &loaded.plan,
            &loaded.plan_metadata,
        )?;
        let mut journal = Some(
            crate::orchestration_event::OrchestrationEventJournal::with_root_parent(
                "test-repo-peer-advisory".to_string(),
                run_id.as_str(),
                None,
            ),
        );
        let wave = provision_peer_advisory_wave(
            &run_dir,
            &loaded.plan_metadata,
            run_id.as_str(),
            &mut journal,
            &mut writer,
        )?
        .context("opt-in peer-advisory wave must be provisioned")?;
        assert!(
            peer_advisory_instructions(&wave.logical_channel, &wave.limits)
                .contains(&wave.logical_channel)
        );

        let shard_a = &loaded.plan.assignments[0];
        let shard_b = &loaded.plan.assignments[1];
        let server_a =
            start_scoped_shard_peer_advisory_messaging(&run_dir, run_id.as_str(), shard_a)?
                .context("shard A must receive scoped peer-advisory server")?;
        let server_b =
            start_scoped_shard_peer_advisory_messaging(&run_dir, run_id.as_str(), shard_b)?
                .context("shard B must receive scoped peer-advisory server")?;

        let env_a = server_a
            .launch()
            .environment_for(run_id.as_str(), &shard_a.id)?;
        let env_b = server_b
            .launch()
            .environment_for(run_id.as_str(), &shard_b.id)?;

        // Shard A publishes a valid repo-relative advisory; Shard B reads and acknowledges it.
        let pub_resp = exchange_loopback(
            &env_a[0].1,
            &env_a[1].1,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "finding",
                    "body": "Located entry point in a.txt",
                    "paths": ["a.txt"]
                }
            }),
        )?;
        assert_eq!(pub_resp["ok"], json!(true), "publish failed: {pub_resp}");
        let msg_id = pub_resp["result"]["id"]
            .as_str()
            .context("message id")?
            .to_string();

        let read_resp = exchange_loopback(
            &env_b[0].1,
            &env_b[1].1,
            json!({ "operation": "read_messages", "max_messages": 2 }),
        )?;
        assert_eq!(read_resp["ok"], json!(true));
        assert_eq!(
            read_resp["result"]["messages"][0]["message_id"],
            json!(msg_id)
        );

        let ack_resp = exchange_loopback(
            &env_b[0].1,
            &env_b[1].1,
            json!({ "operation": "acknowledge", "message_id": msg_id }),
        )?;
        assert_eq!(ack_resp["ok"], json!(true));

        // Repeated over-lane-cap publishes (max_messages_per_lane = 1) trigger chatter rejections
        // and trip the SwarmHealthCircuitBreaker via scheduler chatter-health accounting.
        for _ in 0..3 {
            let rejected = exchange_loopback(
                &env_a[0].1,
                &env_a[1].1,
                json!({
                    "operation": "message",
                    "advisory": {
                        "kind": "question",
                        "body": "Over-cap chatter"
                    }
                }),
            )?;
            assert_eq!(rejected["ok"], json!(false));
        }

        let mut kpis = AutonomyKpiCollector::default();
        let mut breaker = SwarmHealthCircuitBreaker::default();
        {
            let shared = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut writer,
                journal: &mut journal,
                autonomy_kpis: &mut kpis,
                checkpoint: None,
            });
            let trip = super::scheduler::observe_peer_advisory_chatter_health(
                &run_dir,
                &run_id,
                &shared,
                &mut breaker,
            )?;
            assert!(
                trip.is_some(),
                "sustained peer-advisory chatter rejections must open the swarm-health circuit breaker"
            );
        }

        let mut findings = Vec::new();
        let summary = super::reporting::record_peer_advisory_run_summary(
            &run_dir,
            &run_id,
            &mut journal,
            &mut writer,
            &mut findings,
        )?
        .context("peer-advisory summary must be recorded")?;
        assert_eq!(summary.published_messages, 1);
        assert_eq!(summary.acknowledged_messages, 1);
        assert_eq!(summary.chatter_limit_rejections, 3);
        assert!(
            findings.iter().any(|finding| {
                finding.severity == FindingSeverity::Warning
                    && finding.message.contains("3 chatter-limit rejection(s)")
            }),
            "reporting must surface bounded peer-advisory chatter rejections: {findings:?}"
        );

        let events_raw = std::fs::read_to_string(run_dir.join("events/orchestration.jsonl"))?;
        let events: Vec<Value> = events_raw
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        assert!(events.iter().any(|event| {
            event["payload"]["peer_advisory_event_kind"] == json!("channel_provisioned")
        }));
        assert!(events
            .iter()
            .any(|event| { event["payload"]["gate"] == json!("peer_advisory_chatter_health") }));
        assert!(events.iter().any(|event| {
            event["payload"]["peer_advisory_event_kind"] == json!("run_summary")
                && event["payload"]["chatter_limit_rejections"] == json!(3)
        }));

        drop(server_a);
        drop(server_b);
        Ok(())
    }

    #[test]
    fn scoped_peer_advisory_prompt_examples_match_strict_operation_schema_and_omit_generic_ops(
    ) -> Result<()> {
        let limits = crate::messaging::PeerAdvisoryLimits::default();
        let logical_channel = "peer-advisory/explore-0123456789abcdef";
        let assembled = render_prompt_with_scoped_peer_advisory_instructions(
            "Assigned researcher shard prompt.".to_string(),
            logical_channel,
            &limits,
        )?;

        assert!(assembled.contains(logical_channel));
        for unsupported in [
            "send_direct",
            "create_channel",
            "publish_channel",
            "receive_next",
            "receive_next_from_channel",
        ] {
            assert!(
                !assembled.contains(unsupported),
                "scoped peer-advisory prompt must not document unsupported operation `{unsupported}`"
            );
        }

        let (_, examples_section) = assembled
            .split_once("Exact request examples:\n")
            .context("scoped peer-advisory prompt must include `Exact request examples:`")?;
        let example_lines: Vec<&str> = examples_section
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with('{'))
            .collect();
        assert_eq!(
            example_lines.len(),
            3,
            "expected one documented JSON request example per scoped operation, found: {example_lines:?}"
        );

        let mut saw_message = false;
        let mut saw_read_messages = false;
        let mut saw_acknowledge = false;
        for line in example_lines {
            let envelope: serde_json::Map<String, Value> = serde_json::from_str(line)
                .with_context(|| format!("documented example is not a JSON object: {line}"))?;
            assert_eq!(
                envelope.len(),
                2,
                "wire envelope example must have exact fields `bearer` and `request`: {line}"
            );
            assert!(
                envelope.get("bearer").and_then(Value::as_str).is_some(),
                "wire envelope example must include string `bearer`: {line}"
            );
            let request_value = envelope
                .get("request")
                .context("wire envelope example must include `request`")?
                .clone();
            let parsed: super::messaging_bridge::ScopedPeerAdvisoryOperation =
                serde_json::from_value(request_value).with_context(|| {
                    format!(
                        "documented example failed strict ScopedPeerAdvisoryOperation schema parsing: {line}"
                    )
                })?;
            match parsed {
                super::messaging_bridge::ScopedPeerAdvisoryOperation::Message {
                    channel,
                    advisory,
                } => {
                    assert!(channel.is_none());
                    advisory.validate(&limits).context(
                        "documented `message` example must pass PeerAdvisoryPayload validation",
                    )?;
                    assert!(!advisory.paths.is_empty());
                    assert!(!advisory.symbols.is_empty());
                    assert!(!advisory.evidence_refs.is_empty());
                    saw_message = true;
                }
                super::messaging_bridge::ScopedPeerAdvisoryOperation::ReadMessages {
                    channel,
                    max_messages,
                    max_bytes,
                } => {
                    assert!(channel.is_none());
                    assert!(max_messages.is_some());
                    assert!(max_bytes.is_some());
                    saw_read_messages = true;
                }
                super::messaging_bridge::ScopedPeerAdvisoryOperation::Acknowledge {
                    channel,
                    message_id,
                } => {
                    assert!(channel.is_none());
                    crate::messaging::MessageId::new(message_id)
                        .context("documented `acknowledge` example message_id must be valid")?;
                    saw_acknowledge = true;
                }
            }
        }
        assert!(saw_message, "missing documented `message` example");
        assert!(
            saw_read_messages,
            "missing documented `read_messages` example"
        );
        assert!(saw_acknowledge, "missing documented `acknowledge` example");
        Ok(())
    }
}
