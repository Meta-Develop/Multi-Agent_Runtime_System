//! Private supervisor bridge for one run's authenticated messaging session.
//!
//! The supervisor opens this session before assignment dispatch and keeps every presented
//! capability process-local. Loopback IPC borrows only the admitted assignment identity.
//! An explicitly attached Worker inbox accepts durable intent, never execution authority.

mod persistence;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use persistence::seed_base_worker_inbox_test_history;
pub(crate) use persistence::{
    migration_export, migration_import, migration_verify_source, MessagingMigrationHistory,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use persistence::{seed_migration_test_history, verify_migration_test_history};
pub(super) mod worker_request_ipc;
pub(super) mod worker_requests;

#[cfg(test)]
use super::ArtifactFileDisposition;
use super::{
    role_authority::RoleCategory as AssignmentRoleCategory, ArtifactRunWriter,
    OrchestratorAssignment, SupervisorPlan, SupervisorPlanMetadata, WorkerAssignment,
};
use crate::artifacts::state_auth::random_identifier;
use crate::{
    hierarchy_ledger::{HierarchyLedgerSnapshot, RoleCategory},
    messaging::{
        peer_advisory_channel_id, peer_advisory_logical_channel, resolve_peer_advisory_channel_id,
        transport::{serialize_messaging_result, string_array_to_set, AssignmentMessagingServer},
        AcknowledgementOutcome, CredentialRegistry, GovernedChannel, MessageId, MessagingBroker,
        MessagingError, MessagingLimits, PeerAdvisoryLimits, PeerAdvisoryPayload,
        PresentedCredential, PEER_ADVISORY_CHANNEL_PREFIX,
    },
    orchestrator::RunId,
    safe_state::SafeRoot,
};
use anyhow::{bail, Context, Result};
use persistence::PersistentMessagingBinding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(test)]
use std::fs;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Component, Path, PathBuf},
    sync::{Mutex, OnceLock},
};

const SUPERVISOR_MESSAGING_STORE_NAME: &str = "messaging.jsonl";
const SUPERVISOR_MESSAGING_ANCHOR_NAME: &str = "messaging.jsonl.tail-anchor";

pub(super) const MESSAGING_SESSION_DESCRIPTOR_NAME: &str =
    PersistentMessagingBinding::DESCRIPTOR_NAME;

/// One assignment identity that the supervisor has already admitted for launch.
///
/// The category is checked against the validated hierarchy snapshot. It never supplies broker
/// authority itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct LaunchedMessagingIdentity {
    agent_id: String,
    role_category: RoleCategory,
}

impl LaunchedMessagingIdentity {
    pub(super) fn new(agent_id: impl Into<String>, role_category: RoleCategory) -> Self {
        Self {
            agent_id: agent_id.into(),
            role_category,
        }
    }

    pub(super) fn from_orchestrator(assignment: &OrchestratorAssignment) -> Self {
        Self::new(
            assignment.id.clone(),
            hierarchy_role_category(assignment.effective_role_category()),
        )
    }

    pub(super) fn from_worker(assignment: &WorkerAssignment) -> Self {
        Self::new(
            assignment.id.clone(),
            hierarchy_role_category(assignment.effective_role_category()),
        )
    }
}

const fn hierarchy_role_category(category: AssignmentRoleCategory) -> RoleCategory {
    match category {
        AssignmentRoleCategory::DelegatingCoordinator => RoleCategory::DelegatingCoordinator,
        AssignmentRoleCategory::NonDelegatingTerminalWorker => {
            RoleCategory::NonDelegatingTerminalWorker
        }
        AssignmentRoleCategory::ReadOnlyResearcher => RoleCategory::ReadOnlyResearcher,
        AssignmentRoleCategory::ReadOnlyReviewAuditor => RoleCategory::ReadOnlyReviewAuditor,
    }
}

/// Supervisor-provisioned bounds for one `peer-advisory/<wave-id>` channel.
#[derive(Clone, Debug)]
struct PeerAdvisoryChannelConfig {
    logical_channel: String,
    limits: PeerAdvisoryLimits,
}

/// Run-scoped bounded peer-advisory activity and health-accounting counters.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(super) struct PeerAdvisoryRunMetrics {
    pub(super) channels: Vec<String>,
    pub(super) published_messages: usize,
    pub(super) read_batches: usize,
    pub(super) delivered_messages: usize,
    pub(super) acknowledged_messages: usize,
    pub(super) chatter_limit_rejections: usize,
    pub(super) batch_limit_rejections: usize,
    pub(super) hygiene_rejections: usize,
    pub(super) other_rejections: usize,
    pub(super) per_lane_published: BTreeMap<String, usize>,
    pub(super) per_lane_chatter_rejections: BTreeMap<String, usize>,
}

impl PeerAdvisoryRunMetrics {
    pub(super) fn has_activity(&self) -> bool {
        !self.channels.is_empty()
            || self.published_messages > 0
            || self.read_batches > 0
            || self.acknowledged_messages > 0
            || self.total_rejections() > 0
    }

    pub(super) fn total_rejections(&self) -> usize {
        self.chatter_limit_rejections
            .saturating_add(self.batch_limit_rejections)
            .saturating_add(self.hygiene_rejections)
            .saturating_add(self.other_rejections)
    }
}

#[derive(Clone, Debug, Default)]
struct PeerAdvisoryMetricsState {
    metrics: PeerAdvisoryRunMetrics,
    pending_chatter_rejections: usize,
}

impl PeerAdvisoryMetricsState {
    fn register_channel(&mut self, logical_channel: &str) {
        if !self
            .metrics
            .channels
            .iter()
            .any(|existing| existing == logical_channel)
        {
            self.metrics.channels.push(logical_channel.to_string());
            self.metrics.channels.sort();
        }
    }

    fn record_publish(&mut self, task_id: &str, logical_channel: &str) {
        self.register_channel(logical_channel);
        self.metrics.published_messages = self.metrics.published_messages.saturating_add(1);
        let counter = self
            .metrics
            .per_lane_published
            .entry(task_id.to_string())
            .or_insert(0);
        *counter = counter.saturating_add(1);
    }

    fn record_read(&mut self, logical_channel: &str, delivered_count: usize) {
        self.register_channel(logical_channel);
        self.metrics.read_batches = self.metrics.read_batches.saturating_add(1);
        self.metrics.delivered_messages = self
            .metrics
            .delivered_messages
            .saturating_add(delivered_count);
    }

    fn record_ack(&mut self, logical_channel: &str, outcome: AcknowledgementOutcome) {
        self.register_channel(logical_channel);
        if outcome == AcknowledgementOutcome::Acknowledged {
            self.metrics.acknowledged_messages =
                self.metrics.acknowledged_messages.saturating_add(1);
        }
    }

    fn record_error(
        &mut self,
        task_id: &str,
        logical_channel: Option<&str>,
        error: &MessagingError,
    ) {
        if let Some(channel) = logical_channel {
            self.register_channel(channel);
        }
        match error {
            MessagingError::PeerAdvisoryLaneMessageLimitExceeded { .. }
            | MessagingError::PeerAdvisoryRunMessageLimitExceeded { .. } => {
                self.metrics.chatter_limit_rejections =
                    self.metrics.chatter_limit_rejections.saturating_add(1);
                self.pending_chatter_rejections = self.pending_chatter_rejections.saturating_add(1);
                let counter = self
                    .metrics
                    .per_lane_chatter_rejections
                    .entry(task_id.to_string())
                    .or_insert(0);
                *counter = counter.saturating_add(1);
            }
            MessagingError::PeerAdvisoryBatchLimitExceeded { .. } => {
                self.metrics.batch_limit_rejections =
                    self.metrics.batch_limit_rejections.saturating_add(1);
            }
            MessagingError::PeerAdvisoryHostPathRejected { .. }
            | MessagingError::InvalidPeerAdvisoryPath { .. }
            | MessagingError::PayloadContainsCredentialSecret => {
                self.metrics.hygiene_rejections = self.metrics.hygiene_rejections.saturating_add(1);
            }
            _ => {
                self.metrics.other_rejections = self.metrics.other_rejections.saturating_add(1);
            }
        }
    }
}

/// Memory-resident credentials plus the authority and path binding for one supervisor run.
///
/// A single factory may create the broker and later reopen it after the previous handle has been
/// dropped. Production sessions bind a [`PersistentMessagingBinding`] so a fresh process can
/// re-derive credentials; legacy memory-only factories still refuse recovery when credentials are
/// gone.
pub(super) struct SupervisorMessagingSessionFactory {
    artifact_root: SafeRoot,
    store_path: PathBuf,
    initial_hierarchy: HierarchyLedgerSnapshot,
    hierarchy: HierarchyLedgerSnapshot,
    limits: MessagingLimits,
    initial_registry: CredentialRegistry,
    registry: CredentialRegistry,
    capabilities: BTreeMap<String, PresentedCredential>,
    persistent: Option<PersistentMessagingBinding>,
    peer_advisory_channels: Mutex<BTreeMap<String, PeerAdvisoryChannelConfig>>,
    peer_advisory_metrics: Mutex<PeerAdvisoryMetricsState>,
    // Process-local authority; never reconstructed from a descriptor or journal.
    // Only successful fresh initialization installs the exact supervisor-authored plan.
    // Each authored parent carries the only source attempt it may claim next: 1 for
    // its first managed cycle, then 3, 5, ... (#1050).
    fresh_worker_request_parents: Mutex<Option<Vec<(OrchestratorAssignment, usize)>>>,
}

impl SupervisorMessagingSessionFactory {
    #[cfg(test)]
    pub(super) fn new(
        run_artifact_directory: impl AsRef<Path>,
        hierarchy: &HierarchyLedgerSnapshot,
        launched_identities: &[LaunchedMessagingIdentity],
    ) -> Result<Self> {
        Self::new_with_secret_generator(
            run_artifact_directory.as_ref(),
            hierarchy,
            launched_identities,
            |_| random_identifier().context("failed to generate supervisor messaging credential"),
        )
    }

    #[cfg(test)]
    fn new_with_secret_generator<F>(
        run_artifact_directory: &Path,
        hierarchy: &HierarchyLedgerSnapshot,
        launched_identities: &[LaunchedMessagingIdentity],
        mut generate_secret: F,
    ) -> Result<Self>
    where
        F: FnMut(&str) -> Result<String>,
    {
        validate_absolute_run_artifact_directory(run_artifact_directory)?;
        validate_launched_identities(hierarchy, launched_identities)?;

        let artifact_root = SafeRoot::open_existing(run_artifact_directory).with_context(|| {
            format!(
                "supervisor messaging store is not a safe existing directory: {}",
                run_artifact_directory.display()
            )
        })?;
        let store_path = artifact_root
            .direct_child(SUPERVISOR_MESSAGING_STORE_NAME)
            .context("failed to bind supervisor messaging store beneath run artifact directory")?;

        let limits = MessagingLimits::default();
        let mut registry = CredentialRegistry::from_limits(&limits)
            .context("failed to initialize supervisor messaging credential registry")?;
        let mut capabilities = BTreeMap::new();
        for identity in launched_identities {
            let secret = generate_secret(&identity.agent_id).with_context(|| {
                format!(
                    "failed to generate supervisor messaging credential for {:?}",
                    identity.agent_id
                )
            })?;
            let capability = registry
                .register(identity.agent_id.clone(), secret)
                .with_context(|| {
                    format!(
                        "failed to register supervisor messaging identity {:?}",
                        identity.agent_id
                    )
                })?;
            capabilities.insert(identity.agent_id.clone(), capability);
        }

        Ok(Self {
            artifact_root,
            store_path,
            initial_hierarchy: hierarchy.clone(),
            hierarchy: hierarchy.clone(),
            limits,
            initial_registry: registry.clone(),
            registry,
            capabilities,
            persistent: None,
            peer_advisory_channels: Mutex::new(BTreeMap::new()),
            peer_advisory_metrics: Mutex::new(PeerAdvisoryMetricsState::default()),
            fresh_worker_request_parents: Mutex::new(None),
        })
    }

    fn from_persistent_binding(
        run_artifact_directory: &Path,
        binding: PersistentMessagingBinding,
    ) -> Result<Self> {
        validate_absolute_run_artifact_directory(run_artifact_directory)?;
        let hierarchy = binding.hierarchy();
        let launched_identities = binding.identities();
        validate_launched_identities(hierarchy, launched_identities)?;

        let artifact_root = SafeRoot::open_existing(run_artifact_directory).with_context(|| {
            format!(
                "supervisor messaging store is not a safe existing directory: {}",
                run_artifact_directory.display()
            )
        })?;
        let store_path = binding
            .store_path()
            .context("failed to bind durable supervisor messaging store path")?;

        let limits = binding.limits().clone();
        let mut registry = CredentialRegistry::from_limits(&limits)
            .context("failed to initialize supervisor messaging credential registry")?;
        let mut capabilities = BTreeMap::new();
        for identity in launched_identities {
            let secret = binding
                .credential_for(&identity.agent_id)
                .with_context(|| {
                    format!(
                        "failed to derive supervisor messaging credential for {:?}",
                        identity.agent_id
                    )
                })?;
            let capability = registry
                .register(identity.agent_id.clone(), secret)
                .with_context(|| {
                    format!(
                        "failed to register supervisor messaging identity {:?}",
                        identity.agent_id
                    )
                })?;
            capabilities.insert(identity.agent_id.clone(), capability);
        }

        Ok(Self {
            artifact_root,
            store_path,
            initial_hierarchy: hierarchy.clone(),
            hierarchy: hierarchy.clone(),
            limits,
            initial_registry: registry.clone(),
            registry,
            capabilities,
            persistent: Some(binding),
            peer_advisory_channels: Mutex::new(BTreeMap::new()),
            peer_advisory_metrics: Mutex::new(PeerAdvisoryMetricsState::default()),
            fresh_worker_request_parents: Mutex::new(None),
        })
    }

    fn verify_run_and_binding(&self) -> Result<()> {
        self.artifact_root
            .verify()
            .context("supervisor messaging artifact directory changed before broker open")?;
        if let Some(binding) = &self.persistent {
            binding
                .verify()
                .context("supervisor messaging durable binding failed verification")?;
        }
        Ok(())
    }

    fn create_initial_persistent_broker(&self) -> Result<MessagingBroker> {
        let binding = self
            .persistent
            .as_ref()
            .context("persistent supervisor messaging session is not bound")?;
        binding.verify()?;
        self.verify_run_and_binding()?;
        let broker = MessagingBroker::create(
            &self.store_path,
            self.registry.clone(),
            &self.hierarchy,
            self.limits.clone(),
        )
        .context("failed to create durable supervisor messaging broker")?;
        self.artifact_root
            .verify()
            .context("supervisor messaging artifact directory changed after broker creation")?;
        binding.verify()?;
        Ok(broker)
    }

    fn open_existing_broker(&self) -> Result<MessagingBroker> {
        // An ordinary transport reopen is not a new supervisor incarnation.
        // Keep the live factory's unclaimed parent permits; a restored factory
        // starts with none. Any failed authentication still burns all permits.
        let result = self.open_authenticated_broker();
        if result.is_err() {
            self.revoke_fresh_worker_request_admission()?;
        }
        result
    }

    fn open_authenticated_broker(&self) -> Result<MessagingBroker> {
        self.verify_run_and_binding()?;
        let has_dynamic_extensions =
            self.hierarchy.effective_categories != self.initial_hierarchy.effective_categories;
        let broker = if has_dynamic_extensions {
            MessagingBroker::open_with_dynamic_extensions(
                &self.store_path,
                self.initial_registry.clone(),
                self.registry.clone(),
                &self.initial_hierarchy,
                &self.hierarchy,
                self.limits.clone(),
            )
            .context("failed to open dynamically extended supervisor messaging broker")?
        } else if self.persistent.is_some() {
            MessagingBroker::open(
                &self.store_path,
                self.registry.clone(),
                &self.hierarchy,
                self.limits.clone(),
            )
            .context("failed to open durable supervisor messaging broker")?
        } else {
            MessagingBroker::open_or_create(
                &self.store_path,
                self.registry.clone(),
                &self.hierarchy,
                self.limits.clone(),
            )
            .context("failed to open supervisor messaging broker")?
        };
        self.artifact_root
            .verify()
            .context("supervisor messaging artifact directory changed during broker open")?;
        if let Some(binding) = &self.persistent {
            binding.verify()?;
        }
        self.restore_recovered_peer_advisory_channels(&broker)?;
        Ok(broker)
    }

    fn restore_recovered_peer_advisory_channels(&self, broker: &MessagingBroker) -> Result<()> {
        let recovered_channels = broker.peer_advisory_channel_ids();
        if recovered_channels.is_empty() {
            return Ok(());
        }
        let mut channels = self
            .peer_advisory_channels
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory channel registry is poisoned"))?;
        let mut metrics = self
            .peer_advisory_metrics
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory metrics registry is poisoned"))?;
        for canonical_channel_id in recovered_channels {
            let (logical_channel, canonical) =
                resolve_peer_advisory_channel_id(&canonical_channel_id).map_err(messaging_error)?;
            let persisted_limits = broker
                .peer_advisory_channel_limits(&canonical)
                .map_err(messaging_error)?;
            if let Some(existing) = channels.get(&canonical) {
                if existing.limits != persisted_limits {
                    bail!(
                        "recovered peer advisory channel {:?} limits diverged from in-memory configuration",
                        logical_channel
                    );
                }
            } else {
                channels.insert(
                    canonical,
                    PeerAdvisoryChannelConfig {
                        logical_channel: logical_channel.clone(),
                        limits: persisted_limits,
                    },
                );
            }
            metrics.register_channel(&logical_channel);
        }
        Ok(())
    }

    fn replay_persisted_dynamic_extensions(&mut self) -> Result<()> {
        let Some(binding) = self.persistent.as_ref() else {
            return Ok(());
        };
        let extensions = MessagingBroker::inspect_authority_extensions(
            &self.store_path,
            self.initial_registry.clone(),
            &self.initial_hierarchy,
            self.limits.clone(),
        )
        .context("failed to inspect persisted dynamic messaging authority extensions")?;
        for (revision, added_identities) in extensions {
            for (agent_id, role_category) in added_identities {
                let secret = binding
                    .dynamic_credential_for(revision, &agent_id)
                    .with_context(|| {
                        format!(
                            "failed to re-derive dynamic supervisor messaging credential for {agent_id:?} (revision {revision})"
                        )
                    })?;
                let capability = self
                    .registry
                    .register(agent_id.clone(), secret)
                    .with_context(|| {
                        format!(
                            "failed to register recovered dynamic messaging identity {agent_id:?}"
                        )
                    })?;
                self.hierarchy
                    .effective_categories
                    .insert(agent_id.clone(), role_category);
                self.capabilities.insert(agent_id, capability);
            }
        }
        Ok(())
    }

    /// Returns how many additional identities can still be registered in this
    /// session before hitting `limits.max_credentials` or `MAX_AUTHORITY_IDENTITIES`.
    pub(super) fn remaining_credential_capacity(&self) -> usize {
        let ceiling = self
            .limits
            .max_credentials
            .min(crate::messaging::MAX_CREDENTIALS_HARD_LIMIT)
            .min(crate::messaging::MAX_AUTHORITY_IDENTITIES);
        let used = self
            .registry
            .len()
            .max(self.hierarchy.effective_categories.len());
        ceiling.saturating_sub(used)
    }

    fn admit_dynamic_o1_assignments(
        &mut self,
        revision: u32,
        added_assignments: &[OrchestratorAssignment],
    ) -> Result<()> {
        if revision == 0 || added_assignments.is_empty() {
            bail!("dynamic supervisor messaging admission requires revision >= 1 and non-empty assignments");
        }
        let mut added_identities = BTreeMap::new();
        for assignment in added_assignments {
            let identity = LaunchedMessagingIdentity::from_orchestrator(assignment);
            if self
                .hierarchy
                .effective_categories
                .contains_key(&identity.agent_id)
                || added_identities
                    .insert(identity.agent_id.clone(), identity.role_category)
                    .is_some()
            {
                bail!(
                    "dynamic supervisor messaging admission encountered duplicate identity {:?}",
                    identity.agent_id
                );
            }
            for worker in &assignment.worker_assignments {
                let worker_identity = LaunchedMessagingIdentity::from_worker(worker);
                if self
                    .hierarchy
                    .effective_categories
                    .contains_key(&worker_identity.agent_id)
                    || added_identities
                        .insert(
                            worker_identity.agent_id.clone(),
                            worker_identity.role_category,
                        )
                        .is_some()
                {
                    bail!(
                        "dynamic supervisor messaging admission encountered duplicate worker identity {:?}",
                        worker_identity.agent_id
                    );
                }
            }
        }
        let mut added_credentials = Vec::with_capacity(added_identities.len());
        for agent_id in added_identities.keys() {
            let secret = if let Some(binding) = &self.persistent {
                binding.dynamic_credential_for(revision, agent_id)?
            } else {
                random_identifier()
                    .context("failed to generate dynamic supervisor messaging credential")?
            };
            added_credentials.push((agent_id.clone(), secret));
        }
        let mut staged_registry = self.registry.clone();
        for (agent_id, secret) in &added_credentials {
            staged_registry
                .register(agent_id.clone(), secret.clone())
                .with_context(|| {
                    format!(
                        "failed to stage dynamic supervisor messaging credential for {agent_id:?}"
                    )
                })?;
        }
        let mut broker = self.open_existing_broker()?;
        let presented = broker
            .extend_authority(revision, added_identities.clone(), added_credentials)
            .context("failed to persist dynamic supervisor messaging authority extension")?;
        drop(broker);
        self.registry = staged_registry;
        for (agent_id, role_category) in added_identities {
            self.hierarchy
                .effective_categories
                .insert(agent_id, role_category);
        }
        for (agent_id, capability) in presented {
            self.capabilities.insert(agent_id, capability);
        }
        Ok(())
    }

    /// Opens the run's authenticated broker, creating its durable journal on first use.
    pub(super) fn open_or_create(&self) -> Result<MessagingBroker> {
        self.open_existing_broker()
    }

    /// Provisions a supervisor-governed `peer-advisory/<wave-id>` channel with
    /// explicit wave members/publishers and bounded chatter/read caps.
    pub(super) fn provision_peer_advisory_channel<I, M, P, Q>(
        &self,
        coordinator_id: &str,
        wave_id: &str,
        members: I,
        publishers: P,
        limits: PeerAdvisoryLimits,
    ) -> Result<GovernedChannel>
    where
        I: IntoIterator<Item = M>,
        M: Into<String>,
        P: IntoIterator<Item = Q>,
        Q: Into<String>,
    {
        limits.validate().map_err(messaging_error)?;
        let logical_channel = peer_advisory_logical_channel(wave_id).map_err(messaging_error)?;
        let canonical_channel_id = peer_advisory_channel_id(wave_id).map_err(messaging_error)?;
        let coordinator_credential = self.capability_for(coordinator_id)?;
        let mut broker = self.open_or_create()?;
        let channel = broker
            .provision_peer_advisory_channel(
                &coordinator_credential,
                wave_id,
                members,
                publishers,
                limits,
            )
            .map_err(messaging_error)?;
        let mut channels = self
            .peer_advisory_channels
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory channel registry is poisoned"))?;
        channels.insert(
            canonical_channel_id,
            PeerAdvisoryChannelConfig {
                logical_channel: logical_channel.clone(),
                limits,
            },
        );
        let mut metrics = self
            .peer_advisory_metrics
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory metrics registry is poisoned"))?;
        metrics.register_channel(&logical_channel);
        Ok(channel)
    }

    fn peer_advisory_metrics_snapshot(&self) -> Result<PeerAdvisoryRunMetrics> {
        let metrics = self
            .peer_advisory_metrics
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory metrics registry is poisoned"))?;
        Ok(metrics.metrics.clone())
    }

    fn drain_peer_advisory_chatter_rejections(&self) -> Result<usize> {
        let mut metrics = self
            .peer_advisory_metrics
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory metrics registry is poisoned"))?;
        let pending = metrics.pending_chatter_rejections;
        metrics.pending_chatter_rejections = 0;
        Ok(pending)
    }

    fn provisioned_peer_advisory_wave_for_member(
        &self,
        task_id: &str,
    ) -> Result<Option<(String, String, PeerAdvisoryLimits)>> {
        let broker = self.open_or_create()?;
        let channels = self
            .peer_advisory_channels
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory channel registry is poisoned"))?;
        for (canonical_id, config) in channels.iter() {
            if let Some(channel) = broker.channel(canonical_id) {
                if channel.contains_member(task_id) {
                    if let Some(wave_id) = canonical_id.strip_prefix(PEER_ADVISORY_CHANNEL_PREFIX) {
                        return Ok(Some((
                            wave_id.to_string(),
                            config.logical_channel.clone(),
                            config.limits,
                        )));
                    }
                }
            }
        }
        Ok(None)
    }

    fn peer_advisory_channel_config(
        &self,
        canonical_channel_id: &str,
    ) -> Result<PeerAdvisoryChannelConfig> {
        let channels = self
            .peer_advisory_channels
            .lock()
            .map_err(|_| anyhow::anyhow!("peer advisory channel registry is poisoned"))?;
        channels
            .get(canonical_channel_id)
            .cloned()
            .with_context(|| {
                format!(
                    "peer advisory channel {canonical_channel_id:?} was not provisioned by the supervisor"
                )
            })
    }

    fn forbidden_host_prefixes(&self) -> Vec<String> {
        const MAX_DISCOVERED_WORKTREES: usize = 4096;

        fn push_path_prefix(prefixes: &mut BTreeSet<String>, path: &Path) {
            for candidate in [Some(path.to_path_buf()), std::fs::canonicalize(path).ok()]
                .into_iter()
                .flatten()
            {
                if candidate.parent().is_none() {
                    continue;
                }
                if let Some(text) = candidate.to_str() {
                    if !text.is_empty() && text != "/" && text != "\\" {
                        prefixes.insert(text.to_string());
                    }
                }
            }
        }

        let mut prefixes = BTreeSet::new();
        let artifact_path = self.artifact_root.path();
        push_path_prefix(&mut prefixes, artifact_path);
        if let Some(parent) = artifact_path.parent() {
            push_path_prefix(&mut prefixes, parent);
        }

        if let Ok(repo_root) = crate::artifacts::discover_repo_root(artifact_path) {
            push_path_prefix(&mut prefixes, &repo_root);
            if let Ok(repo) = crate::git_repository::open(&repo_root) {
                if let Some(workdir) = repo.workdir() {
                    push_path_prefix(&mut prefixes, workdir);
                }
                let common_dir = repo.commondir();
                push_path_prefix(&mut prefixes, common_dir);
                if common_dir.file_name().is_some_and(|name| name == ".git") {
                    if let Some(primary_root) = common_dir.parent() {
                        push_path_prefix(&mut prefixes, primary_root);
                    }
                }
                if let Ok(worktree_names) = repo.worktrees() {
                    for name in worktree_names
                        .iter()
                        .take(MAX_DISCOVERED_WORKTREES)
                        .flatten()
                    {
                        if let Ok(worktree) = repo.find_worktree(name) {
                            push_path_prefix(&mut prefixes, worktree.path());
                        }
                    }
                }
            }
        }

        prefixes.into_iter().collect()
    }

    /// Returns one launched agent's own process-local presentation capability.
    ///
    /// The returned value is neither serializable nor secret-revealing under `Debug`.
    pub(crate) fn capability_for(&self, agent_id: &str) -> Result<PresentedCredential> {
        self.capabilities
            .get(agent_id)
            .cloned()
            .with_context(|| format!("supervisor messaging identity {agent_id:?} was not launched"))
    }

    /// Binds a caller-supplied run id to this factory's authenticated artifact root.
    pub(crate) fn ensure_authenticated_run_id(&self, run_id: &str) -> Result<()> {
        self.verify_run_and_binding()?;
        let validated = RunId::new(run_id)
            .context("assignment messaging run id is not a valid supervisor run identifier")?;
        let authenticated_leaf = self
            .artifact_root
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .context("supervisor messaging artifact root has no directory name")?;
        if authenticated_leaf != validated.as_str() {
            bail!(
                "assignment messaging run id {:?} does not match the authenticated supervisor run binding {:?}",
                validated.as_str(),
                authenticated_leaf
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn durable_store_path(&self) -> &Path {
        &self.store_path
    }

    /// Legacy unit-fixture path that manifests live broker bytes into the run artifact manifest.
    #[cfg(test)]
    fn legacy_create_manifested_store(&self, writer: &mut ArtifactRunWriter) -> Result<()> {
        if self.persistent.is_some() {
            bail!("legacy manifested store creation is incompatible with durable bindings");
        }
        if self
            .artifact_root
            .direct_child_exists(SUPERVISOR_MESSAGING_STORE_NAME)?
            || self
                .artifact_root
                .direct_child_exists(SUPERVISOR_MESSAGING_ANCHOR_NAME)?
        {
            bail!(
                "supervisor messaging store or tail anchor already exists before initial session admission"
            );
        }

        drop(self.open_or_create()?);
        self.artifact_root
            .verify()
            .context("supervisor messaging artifact directory changed after broker creation")?;
        let anchor_path = self
            .artifact_root
            .direct_child(SUPERVISOR_MESSAGING_ANCHOR_NAME)
            .context("failed to bind supervisor messaging tail anchor")?;
        for (label, path) in [("store", &self.store_path), ("tail anchor", &anchor_path)] {
            let metadata = fs::symlink_metadata(path)
                .with_context(|| format!("failed to inspect newly created messaging {label}"))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                bail!("newly created supervisor messaging {label} is not a regular file");
            }
        }
        let contents = fs::read(&self.store_path)
            .context("failed to read newly created supervisor messaging store")?;
        let anchor_contents = fs::read(&anchor_path)
            .context("failed to read newly created supervisor messaging tail anchor")?;
        fs::remove_file(&self.store_path)
            .context("failed to transfer supervisor messaging store into artifact authority")?;
        fs::remove_file(&anchor_path).context(
            "failed to transfer supervisor messaging tail anchor into artifact authority",
        )?;
        writer
            .write_bytes(
                Path::new(SUPERVISOR_MESSAGING_STORE_NAME),
                &contents,
                ArtifactFileDisposition::PrivateEvidence,
            )
            .context("failed to manifest supervisor messaging store")?;
        writer
            .write_bytes(
                Path::new(SUPERVISOR_MESSAGING_ANCHOR_NAME),
                &anchor_contents,
                ArtifactFileDisposition::PrivateEvidence,
            )
            .context("failed to manifest supervisor messaging tail anchor")?;
        drop(
            self.open_or_create()
                .context("failed to verify manifested supervisor messaging store")?,
        );
        Ok(())
    }
}

fn run_sessions() -> &'static Mutex<BTreeMap<PathBuf, SupervisorMessagingSessionFactory>> {
    static RUN_SESSIONS: OnceLock<Mutex<BTreeMap<PathBuf, SupervisorMessagingSessionFactory>>> =
        OnceLock::new();
    RUN_SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn legacy_artifact_messaging_exists(run_directory: &Path) -> Result<bool> {
    let store = run_directory.join(SUPERVISOR_MESSAGING_STORE_NAME);
    let anchor = run_directory.join(SUPERVISOR_MESSAGING_ANCHOR_NAME);
    Ok(store
        .try_exists()
        .context("failed to inspect legacy supervisor messaging store")?
        || anchor
            .try_exists()
            .context("failed to inspect legacy supervisor messaging tail anchor")?)
}

fn authenticated_descriptor_present(run_directory: &Path) -> Result<bool> {
    run_directory
        .join(MESSAGING_SESSION_DESCRIPTOR_NAME)
        .try_exists()
        .context("failed to inspect supervisor messaging session descriptor")
}

fn legacy_credentials_unavailable_message(store: &Path) -> String {
    format!(
        "supervisor messaging journal {} cannot be resumed because its memory-resident credentials are unavailable; refusing to grant replacement identities",
        store.display()
    )
}

/// Establishes exactly one process-local identity set for an authenticated supervisor run.
///
/// This is called from scheduler evidence initialization after plan normalization and before the
/// first dispatch-capable scheduler action. Durable sessions restore their authenticated authority;
/// legacy journals still require their original memory-resident credentials.
pub(super) fn initialize_supervisor_messaging_session(
    writer: &mut ArtifactRunWriter,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    let run_directory = writer.run_dir().to_path_buf();
    // Serialize creation with recovery/reinitialization: a racing reopen must not be
    // overwritten by a late fresh factory and thereby regain one-shot authority.
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    if let Some(existing) = sessions.get(&run_directory) {
        existing.revoke_fresh_worker_request_admission()?;
    }
    if plan.assignments.is_empty() {
        return Ok(());
    }
    let (hierarchy, identities) = admitted_messaging_authority(plan, metadata)?;

    sessions.retain(|directory, _| {
        directory.is_dir()
            && !directory
                .join(super::ARTIFACT_FINALIZATION_MARKER)
                .is_file()
    });
    if let Some(existing) = sessions.get(&run_directory) {
        existing.revalidate_authority(&hierarchy, &identities)?;
        drop(existing.open_or_create()?);
        return Ok(());
    }

    if legacy_artifact_messaging_exists(&run_directory)? {
        bail!(
            "supervisor messaging journal exists but its memory-resident credentials are unavailable; refusing to grant replacement identities"
        );
    }

    let (binding, newly_created) =
        PersistentMessagingBinding::prepare(writer, &hierarchy, &identities)
            .context("supervisor messaging durable session preparation failed")?;
    let mut factory =
        SupervisorMessagingSessionFactory::from_persistent_binding(&run_directory, binding)
            .context("supervisor messaging pre-launch admission failed")?;
    if newly_created {
        drop(
            factory
                .create_initial_persistent_broker()
                .context("supervisor messaging pre-launch journal creation failed")?,
        );
        let mut parents = Vec::new();
        for parent in &plan.assignments {
            parents.push((parent.clone(), 1));
        }
        factory.fresh_worker_request_parents = Mutex::new(Some(parents));
    } else {
        factory.replay_persisted_dynamic_extensions()?;
        drop(
            factory
                .open_existing_broker()
                .context("supervisor messaging pre-launch journal open failed")?,
        );
    }

    sessions.insert(run_directory, factory);
    Ok(())
}

fn recover_persistent_supervisor_messaging_factory(
    run_directory: &Path,
) -> Result<SupervisorMessagingSessionFactory> {
    let binding = PersistentMessagingBinding::open(run_directory)
        .context("failed to authenticate supervisor messaging session descriptor")?;
    let mut factory =
        SupervisorMessagingSessionFactory::from_persistent_binding(run_directory, binding)?;
    factory.replay_persisted_dynamic_extensions()?;
    drop(
        factory
            .open_existing_broker()
            .context("failed to recover durable supervisor messaging journal")?,
    );
    Ok(factory)
}

/// Authenticates and replays an existing durable session, retaining legacy credential refusals.
pub(super) fn recover_supervisor_messaging_session(run_directory: &Path) -> Result<()> {
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    if let Some(existing) = sessions.get(run_directory) {
        drop(existing.open_or_create()?);
        return Ok(());
    }

    let has_legacy = legacy_artifact_messaging_exists(run_directory)?;
    let has_descriptor = authenticated_descriptor_present(run_directory)?;
    if !has_legacy && !has_descriptor {
        return Ok(());
    }

    if has_descriptor {
        let factory = recover_persistent_supervisor_messaging_factory(run_directory)?;
        sessions.insert(run_directory.to_path_buf(), factory);
        return Ok(());
    }

    let store = run_directory.join(SUPERVISOR_MESSAGING_STORE_NAME);
    bail!(legacy_credentials_unavailable_message(&store));
}

#[cfg(test)]
pub(super) fn read_persistent_supervisor_messaging_journal_for_test(
    run_directory: &Path,
) -> Result<String> {
    let binding = PersistentMessagingBinding::open(run_directory)?;
    let factory =
        SupervisorMessagingSessionFactory::from_persistent_binding(run_directory, binding)?;
    let _broker = factory.open_existing_broker()?;
    let journal = fs::read_to_string(factory.durable_store_path())
        .context("read durable messaging journal from state namespace")?;
    Ok(journal)
}

#[cfg(test)]
pub(super) fn forget_supervisor_messaging_session_for_test(run_directory: &Path) -> Result<()> {
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    sessions
        .remove(run_directory)
        .context("supervisor messaging test session is not initialized")?;
    Ok(())
}

/// Drops any cached process-local session for `run_directory`, performs a fresh
/// cold recovery from disk, and runs `operation` against the recovered factory
/// without relying on the global cache to retain an already-finalized run while
/// concurrent tests call `initialize_supervisor_messaging_session`.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn with_cold_recovered_supervisor_messaging_session_for_test<T>(
    run_directory: &Path,
    operation: impl FnOnce(&SupervisorMessagingSessionFactory) -> Result<T>,
) -> Result<T> {
    {
        let mut sessions = run_sessions()
            .lock()
            .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
        sessions.remove(run_directory);
    }
    let factory = recover_persistent_supervisor_messaging_factory(run_directory)?;
    operation(&factory)
}

#[cfg(test)]
pub(super) fn register_in_memory_test_session(
    run_directory: &Path,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    if plan.assignments.is_empty() {
        return Ok(());
    }
    let (hierarchy, identities) = admitted_messaging_authority(plan, metadata)?;
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    let factory = SupervisorMessagingSessionFactory::new(run_directory, &hierarchy, &identities)
        .context("in-memory supervisor messaging test admission failed")?;
    drop(factory.open_or_create()?);
    sessions.insert(run_directory.to_path_buf(), factory);
    Ok(())
}

#[cfg(test)]
pub(super) fn legacy_initialize_supervisor_messaging_session_for_test(
    writer: &mut ArtifactRunWriter,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    if plan.assignments.is_empty() {
        return Ok(());
    }
    let run_directory = writer.run_dir().to_path_buf();
    let (hierarchy, identities) = admitted_messaging_authority(plan, metadata)?;
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    if sessions.contains_key(&run_directory) {
        bail!("legacy messaging test session is already initialized");
    }
    if authenticated_descriptor_present(&run_directory)? {
        bail!("legacy messaging test fixture cannot share a durable descriptor");
    }
    let factory = SupervisorMessagingSessionFactory::new(&run_directory, &hierarchy, &identities)
        .context("legacy supervisor messaging pre-launch admission failed")?;
    factory
        .legacy_create_manifested_store(writer)
        .context("legacy supervisor messaging pre-launch journal creation failed")?;
    sessions.insert(run_directory, factory);
    Ok(())
}

/// Returns the remaining messaging credential capacity for `run_directory`,
/// recovering a persisted session if present. Returns `Ok(None)` when no
/// messaging session has been initialized for `run_directory`.
pub(super) fn remaining_messaging_credential_capacity(
    run_directory: &Path,
) -> Result<Option<usize>> {
    {
        let sessions = run_sessions()
            .lock()
            .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
        if let Some(factory) = sessions.get(run_directory) {
            return Ok(Some(factory.remaining_credential_capacity()));
        }
    }
    if !authenticated_descriptor_present(run_directory)? {
        return Ok(None);
    }
    recover_supervisor_messaging_session(run_directory)?;
    let sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    Ok(sessions
        .get(run_directory)
        .map(SupervisorMessagingSessionFactory::remaining_credential_capacity))
}

/// Durably admits newly synthesized O1 assignments from an O2 [`PlanRevision`]
/// into the run's authenticated messaging session and HMAC-chained journal.
pub(super) fn admit_dynamic_o1_messaging_identities(
    run_directory: &Path,
    revision: u32,
    added_assignments: &[OrchestratorAssignment],
) -> Result<()> {
    recover_supervisor_messaging_session(run_directory)?;
    let mut sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    let factory = sessions
        .get_mut(run_directory)
        .context("supervisor messaging session is not initialized")?;
    factory.admit_dynamic_o1_assignments(revision, added_assignments)
}

pub(super) fn with_supervisor_messaging_session<T>(
    run_directory: &Path,
    operation: impl FnOnce(&SupervisorMessagingSessionFactory) -> Result<T>,
) -> Result<T> {
    let sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    let factory = sessions
        .get(run_directory)
        .context("supervisor messaging session is not initialized")?;
    operation(factory)
}

/// Starts loopback assignment messaging for one already-admitted `task_id`.
pub(super) fn start_assignment_messaging(
    run_directory: &Path,
    run_id: &str,
    task_id: &str,
) -> Result<AssignmentMessagingServer> {
    start_assignment_messaging_inner(run_directory, run_id, task_id, None)
}

/// Provisions a supervisor-governed `peer-advisory/<wave-id>` channel inside an
/// initialized run messaging session.
pub(crate) fn provision_supervisor_peer_advisory_channel<I, M, P, Q>(
    run_directory: &Path,
    coordinator_id: &str,
    wave_id: &str,
    members: I,
    publishers: P,
    limits: PeerAdvisoryLimits,
) -> Result<GovernedChannel>
where
    I: IntoIterator<Item = M>,
    M: Into<String>,
    P: IntoIterator<Item = Q>,
    Q: Into<String>,
{
    recover_supervisor_messaging_session(run_directory)?;
    with_supervisor_messaging_session(run_directory, |factory| {
        factory.provision_peer_advisory_channel(
            coordinator_id,
            wave_id,
            members,
            publishers,
            limits,
        )
    })
}

/// Returns the provisioned `(wave_id, logical_channel, limits)` for `task_id`
/// if the run's messaging session has an opt-in peer-advisory channel containing
/// `task_id`, or `Ok(None)` when opt-in peer sharing is disabled or absent.
pub(super) fn provisioned_peer_advisory_wave_for_task(
    run_directory: &Path,
    task_id: &str,
) -> Result<Option<(String, String, PeerAdvisoryLimits)>> {
    let has_session = {
        let sessions = run_sessions()
            .lock()
            .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
        sessions.contains_key(run_directory)
    };
    if !has_session {
        if !authenticated_descriptor_present(run_directory)? {
            return Ok(None);
        }
        recover_supervisor_messaging_session(run_directory)?;
    }
    with_supervisor_messaging_session(run_directory, |factory| {
        factory.provisioned_peer_advisory_wave_for_member(task_id)
    })
}

/// Returns the current run-scoped peer-advisory metrics snapshot, or `Ok(None)`
/// if no messaging session exists for `run_directory`.
pub(super) fn snapshot_peer_advisory_metrics(
    run_directory: &Path,
) -> Result<Option<PeerAdvisoryRunMetrics>> {
    let sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    let Some(factory) = sessions.get(run_directory) else {
        return Ok(None);
    };
    factory.peer_advisory_metrics_snapshot().map(Some)
}

/// Drains newly observed peer-advisory chatter-limit rejections for scheduler
/// swarm-health accounting.
pub(super) fn drain_peer_advisory_chatter_pressure(run_directory: &Path) -> Result<usize> {
    let sessions = run_sessions()
        .lock()
        .map_err(|_| anyhow::anyhow!("supervisor messaging session registry is poisoned"))?;
    let Some(factory) = sessions.get(run_directory) else {
        return Ok(0);
    };
    factory.drain_peer_advisory_chatter_rejections()
}

/// Starts a Phase 1 scoped loopback IPC listener bound strictly to one
/// supervisor-provisioned `peer-advisory/<wave-id>` channel.
///
/// Only explicit members of the provisioned wave channel are admitted, and the
/// listener exposes only `message`, `read_messages`, and `acknowledge` on that
/// bound channel (zero direct peer-to-peer sockets, zero channel creation, zero
/// cross-worktree visibility).
pub(crate) fn start_scoped_peer_advisory_messaging(
    run_directory: &Path,
    run_id: &str,
    task_id: &str,
    wave_id: &str,
) -> Result<AssignmentMessagingServer> {
    recover_supervisor_messaging_session(run_directory)?;
    let canonical_channel_id = peer_advisory_channel_id(wave_id).map_err(messaging_error)?;
    let (bound_run_id, logical_channel) =
        with_supervisor_messaging_session(run_directory, |factory| {
            factory.ensure_authenticated_run_id(run_id)?;
            let _credential = factory.capability_for(task_id).with_context(|| {
                format!(
                    "peer advisory messaging transport cannot bind to non-admitted task {:?}",
                    task_id
                )
            })?;
            let broker = factory.open_or_create()?;
            let config = factory.peer_advisory_channel_config(&canonical_channel_id)?;
            let channel = broker.channel(&canonical_channel_id).with_context(|| {
                format!(
                    "peer advisory channel {:?} is missing from broker state",
                    config.logical_channel
                )
            })?;
            if !channel.contains_member(task_id) {
                bail!(
                    "task {:?} is not an admitted member of peer advisory channel {:?}",
                    task_id,
                    config.logical_channel
                );
            }
            let validated_run_id =
                RunId::new(run_id).map(|validated| validated.as_str().to_string())?;
            Ok((validated_run_id, config.logical_channel))
        })?;

    let run_directory = run_directory.to_path_buf();
    let handler_task_id = task_id.to_string();
    let bound_channel = logical_channel;
    AssignmentMessagingServer::start(&bound_run_id, task_id, move |request| {
        dispatch_scoped_peer_advisory_operation(
            &run_directory,
            &handler_task_id,
            &bound_channel,
            request,
        )
    })
}

fn start_assignment_messaging_inner(
    run_directory: &Path,
    run_id: &str,
    task_id: &str,
    worker_inbox: Option<std::sync::Arc<worker_request_ipc::WorkerRequestIpc>>,
) -> Result<AssignmentMessagingServer> {
    recover_supervisor_messaging_session(run_directory)?;
    let bound_run_id = with_supervisor_messaging_session(run_directory, |factory| {
        factory.ensure_authenticated_run_id(run_id)?;
        factory
            .capability_for(task_id)
            .map(|_| ())
            .with_context(|| {
                format!(
                    "assignment messaging transport cannot bind to non-admitted task {:?}",
                    task_id
                )
            })?;
        RunId::new(run_id).map(|validated| validated.as_str().to_string())
    })?;
    if let Some(inbox) = &worker_inbox {
        with_supervisor_messaging_session(run_directory, |factory| inbox.verify(factory, task_id))?;
    }
    let run_directory = run_directory.to_path_buf();
    let handler_task_id = task_id.to_string();
    AssignmentMessagingServer::start(&bound_run_id, task_id, move |request| {
        dispatch_assignment_operation(
            &run_directory,
            &handler_task_id,
            worker_inbox.as_deref(),
            request,
        )
    })
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum AssignmentMessagingOperation {
    SubmitWorkerRequest {
        request_id: String,
        worker_id: String,
    },
    WorkerRequestStatus {
        request_id: String,
    },
    SendDirect {
        recipient_id: String,
        payload: Value,
    },
    CreateChannel {
        channel_id: String,
        members: Vec<String>,
        publishers: Vec<String>,
    },
    PublishChannel {
        channel_id: String,
        payload: Value,
    },
    ReceiveNext {},
    ReceiveNextFromChannel {
        channel_id: String,
    },
    Acknowledge {
        message_id: String,
    },
    Message {
        channel: String,
        advisory: PeerAdvisoryPayload,
    },
    ReadMessages {
        channel: String,
        #[serde(default)]
        max_messages: Option<usize>,
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    AcknowledgePeerMessage {
        channel: String,
        message_id: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ScopedPeerAdvisoryOperation {
    Message {
        #[serde(default)]
        channel: Option<String>,
        advisory: PeerAdvisoryPayload,
    },
    ReadMessages {
        #[serde(default)]
        channel: Option<String>,
        #[serde(default)]
        max_messages: Option<usize>,
        #[serde(default)]
        max_bytes: Option<usize>,
    },
    Acknowledge {
        #[serde(default)]
        channel: Option<String>,
        message_id: String,
    },
}

fn resolve_scoped_peer_channel(
    bound_logical_channel: &str,
    requested_channel: Option<&str>,
) -> Result<(String, String)> {
    let (bound_logical, bound_canonical) =
        resolve_peer_advisory_channel_id(bound_logical_channel).map_err(messaging_error)?;
    if let Some(requested) = requested_channel {
        let (_requested_logical, requested_canonical) =
            resolve_peer_advisory_channel_id(requested).map_err(messaging_error)?;
        if requested_canonical != bound_canonical {
            bail!(
                "scoped peer advisory endpoint is bound to {:?} and refuses channel {:?}",
                bound_logical,
                requested
            );
        }
    }
    Ok((bound_logical, bound_canonical))
}

fn dispatch_scoped_peer_advisory_operation(
    run_directory: &Path,
    task_id: &str,
    bound_logical_channel: &str,
    request: Value,
) -> Result<Value> {
    let operation: ScopedPeerAdvisoryOperation = serde_json::from_value(request).context(
        "scoped peer advisory operation is ill-typed, disallowed, or contains unknown fields",
    )?;
    with_supervisor_messaging_session(run_directory, |factory| {
        let credential = factory.capability_for(task_id)?;
        let mut broker = factory.open_or_create()?;
        match operation {
            ScopedPeerAdvisoryOperation::Message { channel, advisory } => {
                let (logical, canonical) =
                    resolve_scoped_peer_channel(bound_logical_channel, channel.as_deref())?;
                let config = factory.peer_advisory_channel_config(&canonical)?;
                let prefixes_owned = factory.forbidden_host_prefixes();
                let prefixes: Vec<&str> = prefixes_owned.iter().map(String::as_str).collect();
                let envelope = match broker.publish_peer_advisory_with_host_prefixes(
                    &credential,
                    &logical,
                    &advisory,
                    &config.limits,
                    &prefixes,
                ) {
                    Ok(envelope) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_publish(task_id, &logical);
                        }
                        envelope
                    }
                    Err(error) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_error(task_id, Some(&logical), &error);
                        }
                        return Err(messaging_error(error));
                    }
                };
                serialize_messaging_result(&envelope)
                    .context("failed to serialize peer advisory message result")
            }
            ScopedPeerAdvisoryOperation::ReadMessages {
                channel,
                max_messages,
                max_bytes,
            } => {
                let (logical, canonical) =
                    resolve_scoped_peer_channel(bound_logical_channel, channel.as_deref())?;
                let config = factory.peer_advisory_channel_config(&canonical)?;
                let batch = match broker.read_peer_advisories(
                    &credential,
                    &logical,
                    max_messages,
                    max_bytes,
                    &config.limits,
                ) {
                    Ok(batch) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_read(&logical, batch.messages.len());
                        }
                        batch
                    }
                    Err(error) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_error(task_id, Some(&logical), &error);
                        }
                        return Err(messaging_error(error));
                    }
                };
                serialize_messaging_result(&batch)
                    .context("failed to serialize peer advisory read_messages result")
            }
            ScopedPeerAdvisoryOperation::Acknowledge {
                channel,
                message_id,
            } => {
                let (logical, canonical) =
                    resolve_scoped_peer_channel(bound_logical_channel, channel.as_deref())?;
                let _config = factory.peer_advisory_channel_config(&canonical)?;
                let message_id = MessageId::new(message_id).map_err(|error| {
                    anyhow::anyhow!("acknowledge message_id is invalid: {error}")
                })?;
                let outcome =
                    match broker.acknowledge_peer_advisory(&credential, &logical, &message_id) {
                        Ok(outcome) => {
                            if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                                metrics.record_ack(&logical, outcome);
                            }
                            outcome
                        }
                        Err(error) => {
                            if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                                metrics.record_error(task_id, Some(&logical), &error);
                            }
                            return Err(messaging_error(error));
                        }
                    };
                serialize_acknowledgement_outcome(outcome)
            }
        }
    })
}

#[cfg(test)]
fn dispatch_assignment_messaging_operation(
    run_directory: &Path,
    task_id: &str,
    request: Value,
) -> Result<Value> {
    dispatch_assignment_operation(run_directory, task_id, None, request)
}

fn dispatch_assignment_operation(
    run_directory: &Path,
    task_id: &str,
    worker_inbox: Option<&worker_request_ipc::WorkerRequestIpc>,
    request: Value,
) -> Result<Value> {
    let operation: AssignmentMessagingOperation = serde_json::from_value(request)
        .context("assignment messaging operation is ill-typed or contains unknown fields")?;
    with_supervisor_messaging_session(run_directory, |factory| {
        let credential = factory.capability_for(task_id)?;
        match &operation {
            AssignmentMessagingOperation::SubmitWorkerRequest {
                request_id,
                worker_id,
            } => {
                return worker_inbox
                    .context("Worker request inbox is not attached to this attempt")?
                    .submit(factory, task_id, request_id, worker_id);
            }
            AssignmentMessagingOperation::WorkerRequestStatus { request_id } => {
                return worker_inbox
                    .context("Worker request inbox is not attached to this attempt")?
                    .status(factory, task_id, request_id);
            }
            _ => {}
        }
        let mut broker = factory.open_or_create()?;
        match operation {
            AssignmentMessagingOperation::SubmitWorkerRequest { .. }
            | AssignmentMessagingOperation::WorkerRequestStatus { .. } => unreachable!(),
            AssignmentMessagingOperation::SendDirect {
                recipient_id,
                payload,
            } => {
                let envelope = broker
                    .send_direct(&credential, recipient_id, payload)
                    .map_err(messaging_error)?;
                serialize_messaging_result(&envelope)
                    .context("failed to serialize send_direct result")
            }
            AssignmentMessagingOperation::CreateChannel {
                channel_id,
                members,
                publishers,
            } => {
                let members = string_array_to_set(members);
                let publishers = string_array_to_set(publishers);
                let channel = broker
                    .create_channel(&credential, channel_id, members, publishers)
                    .map_err(messaging_error)?;
                serialize_messaging_result(&channel)
                    .context("failed to serialize create_channel result")
            }
            AssignmentMessagingOperation::PublishChannel {
                channel_id,
                payload,
            } => {
                let envelope = broker
                    .publish_channel(&credential, channel_id, payload)
                    .map_err(messaging_error)?;
                serialize_messaging_result(&envelope)
                    .context("failed to serialize publish_channel result")
            }
            AssignmentMessagingOperation::ReceiveNext {} => {
                let envelope = broker.receive_next(&credential).map_err(messaging_error)?;
                match envelope {
                    Some(envelope) => serialize_messaging_result(&envelope)
                        .context("failed to serialize receive_next result"),
                    None => Ok(Value::Null),
                }
            }
            AssignmentMessagingOperation::ReceiveNextFromChannel { channel_id } => {
                let envelope = broker
                    .receive_next_from_channel(&credential, channel_id)
                    .map_err(messaging_error)?;
                match envelope {
                    Some(envelope) => serialize_messaging_result(&envelope)
                        .context("failed to serialize receive_next_from_channel result"),
                    None => Ok(Value::Null),
                }
            }
            AssignmentMessagingOperation::Acknowledge { message_id } => {
                let message_id = MessageId::new(message_id).map_err(|error| {
                    anyhow::anyhow!("acknowledge message_id is invalid: {error}")
                })?;
                let outcome = broker
                    .acknowledge(&credential, &message_id)
                    .map_err(messaging_error)?;
                serialize_acknowledgement_outcome(outcome)
            }
            AssignmentMessagingOperation::Message { channel, advisory } => {
                let (logical, canonical) =
                    resolve_peer_advisory_channel_id(&channel).map_err(messaging_error)?;
                let config = factory.peer_advisory_channel_config(&canonical)?;
                let prefixes_owned = factory.forbidden_host_prefixes();
                let prefixes: Vec<&str> = prefixes_owned.iter().map(String::as_str).collect();
                let envelope = match broker.publish_peer_advisory_with_host_prefixes(
                    &credential,
                    &logical,
                    &advisory,
                    &config.limits,
                    &prefixes,
                ) {
                    Ok(envelope) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_publish(task_id, &logical);
                        }
                        envelope
                    }
                    Err(error) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_error(task_id, Some(&logical), &error);
                        }
                        return Err(messaging_error(error));
                    }
                };
                serialize_messaging_result(&envelope)
                    .context("failed to serialize peer advisory message result")
            }
            AssignmentMessagingOperation::ReadMessages {
                channel,
                max_messages,
                max_bytes,
            } => {
                let (logical, canonical) =
                    resolve_peer_advisory_channel_id(&channel).map_err(messaging_error)?;
                let config = factory.peer_advisory_channel_config(&canonical)?;
                let batch = match broker.read_peer_advisories(
                    &credential,
                    &logical,
                    max_messages,
                    max_bytes,
                    &config.limits,
                ) {
                    Ok(batch) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_read(&logical, batch.messages.len());
                        }
                        batch
                    }
                    Err(error) => {
                        if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                            metrics.record_error(task_id, Some(&logical), &error);
                        }
                        return Err(messaging_error(error));
                    }
                };
                serialize_messaging_result(&batch)
                    .context("failed to serialize peer advisory read_messages result")
            }
            AssignmentMessagingOperation::AcknowledgePeerMessage {
                channel,
                message_id,
            } => {
                let (logical, canonical) =
                    resolve_peer_advisory_channel_id(&channel).map_err(messaging_error)?;
                let _config = factory.peer_advisory_channel_config(&canonical)?;
                let message_id = MessageId::new(message_id).map_err(|error| {
                    anyhow::anyhow!("acknowledge message_id is invalid: {error}")
                })?;
                let outcome =
                    match broker.acknowledge_peer_advisory(&credential, &logical, &message_id) {
                        Ok(outcome) => {
                            if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                                metrics.record_ack(&logical, outcome);
                            }
                            outcome
                        }
                        Err(error) => {
                            if let Ok(mut metrics) = factory.peer_advisory_metrics.lock() {
                                metrics.record_error(task_id, Some(&logical), &error);
                            }
                            return Err(messaging_error(error));
                        }
                    };
                serialize_acknowledgement_outcome(outcome)
            }
        }
    })
}

fn serialize_acknowledgement_outcome(outcome: AcknowledgementOutcome) -> Result<Value> {
    let label = match outcome {
        AcknowledgementOutcome::Acknowledged => "acknowledged",
        AcknowledgementOutcome::AlreadyAcknowledged => "already_acknowledged",
    };
    Ok(json!(label))
}

fn messaging_error(error: MessagingError) -> anyhow::Error {
    anyhow::Error::new(error)
}

fn admitted_messaging_authority(
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<(HierarchyLedgerSnapshot, Vec<LaunchedMessagingIdentity>)> {
    // The scheduler treats an absent supplied schedule as the validated flat-plan schedule. Keep
    // messaging admission on that same authority path: an explicit schedule must match exactly,
    // while absence never invents identities beyond the already-normalized plan.
    let schedule = (!metadata.assignment_schedule.is_empty())
        .then_some(metadata.assignment_schedule.as_slice());
    if schedule.is_some_and(|schedule| schedule.len() != plan.assignments.len()) {
        bail!("validated assignment schedule does not cover every messaging identity owner");
    }

    let mut hierarchy = HierarchyLedgerSnapshot::default();
    let mut identities = Vec::new();
    for (index, assignment) in plan.assignments.iter().enumerate() {
        if let Some(entry) = schedule.and_then(|schedule| schedule.get(index)) {
            if entry.flattened_index != index {
                bail!(
                    "validated assignment schedule entry {:?} has unexpected flattened index {}",
                    entry.assignment_id,
                    entry.flattened_index
                );
            }
            if entry.assignment_id != assignment.id {
                bail!(
                    "validated assignment schedule identity {:?} does not match plan identity {:?}",
                    entry.assignment_id,
                    assignment.id
                );
            }
        }
        insert_admitted_identity(
            &mut hierarchy,
            &mut identities,
            LaunchedMessagingIdentity::from_orchestrator(assignment),
        )?;
        for worker in &assignment.worker_assignments {
            insert_admitted_identity(
                &mut hierarchy,
                &mut identities,
                LaunchedMessagingIdentity::from_worker(worker),
            )?;
        }
    }
    if super::sharded_exploration::peer_advisory_wave(metadata).is_some() {
        insert_admitted_identity(
            &mut hierarchy,
            &mut identities,
            LaunchedMessagingIdentity::new(
                super::sharded_exploration::SUPERVISOR_PEER_ADVISORY_COORDINATOR_ID,
                RoleCategory::DelegatingCoordinator,
            ),
        )?;
    }
    validate_launched_identities(&hierarchy, &identities)?;
    Ok((hierarchy, identities))
}

fn insert_admitted_identity(
    hierarchy: &mut HierarchyLedgerSnapshot,
    identities: &mut Vec<LaunchedMessagingIdentity>,
    identity: LaunchedMessagingIdentity,
) -> Result<()> {
    if hierarchy
        .effective_categories
        .insert(identity.agent_id.clone(), identity.role_category)
        .is_some()
    {
        bail!(
            "validated supervisor plan contains duplicate messaging identity {:?}",
            identity.agent_id
        );
    }
    identities.push(identity);
    Ok(())
}

impl SupervisorMessagingSessionFactory {
    fn revalidate_authority(
        &self,
        hierarchy: &HierarchyLedgerSnapshot,
        identities: &[LaunchedMessagingIdentity],
    ) -> Result<()> {
        if let Some(binding) = &self.persistent {
            binding.verify_authority(hierarchy, identities)?;
            return Ok(());
        }
        self.validate_session_authority(hierarchy, identities)
    }

    fn validate_session_authority(
        &self,
        hierarchy: &HierarchyLedgerSnapshot,
        identities: &[LaunchedMessagingIdentity],
    ) -> Result<()> {
        validate_launched_identities(hierarchy, identities)?;
        if self.hierarchy.effective_categories != hierarchy.effective_categories
            || self.capabilities.len() != identities.len()
            || identities
                .iter()
                .any(|identity| !self.capabilities.contains_key(&identity.agent_id))
        {
            bail!(
                "supervisor messaging resume authority differs from the originally admitted identity set"
            );
        }
        Ok(())
    }
}

impl fmt::Debug for SupervisorMessagingSessionFactory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupervisorMessagingSessionFactory")
            .field("artifact_root", &self.artifact_root.path())
            .field("store_path", &self.store_path)
            .field("persistent", &self.persistent.is_some())
            .field(
                "capability_principals",
                &self.capabilities.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn validate_absolute_run_artifact_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!(
            "supervisor messaging run artifact directory must be absolute: {}",
            path.display()
        );
    }
    for component in path.components() {
        match component {
            Component::ParentDir => bail!(
                "supervisor messaging run artifact directory must not contain a path escape: {}",
                path.display()
            ),
            Component::CurDir => bail!(
                "supervisor messaging run artifact directory must be lexically normalized: {}",
                path.display()
            ),
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn validate_launched_identities(
    hierarchy: &HierarchyLedgerSnapshot,
    launched_identities: &[LaunchedMessagingIdentity],
) -> Result<()> {
    if launched_identities.is_empty() {
        bail!("supervisor messaging session requires at least one launched identity");
    }

    let mut unique = BTreeSet::new();
    for identity in launched_identities {
        if !unique.insert(identity.agent_id.as_str()) {
            bail!(
                "duplicate supervisor messaging identity {:?}",
                identity.agent_id
            );
        }
        let ledger_category = hierarchy
            .effective_categories
            .get(&identity.agent_id)
            .with_context(|| {
                format!(
                    "supervisor messaging identity {:?} is absent from the validated hierarchy ledger",
                    identity.agent_id
                )
            })?;
        if *ledger_category != identity.role_category {
            bail!(
                "supervisor messaging identity {:?} declared role {}, but the validated hierarchy ledger binds role {}",
                identity.agent_id,
                identity.role_category.as_str(),
                ledger_category.as_str()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{cell::Cell, fs};

    const COORDINATOR_SECRET: &str = "coordinator-secret-known-only-to-this-test";
    const WORKER_SECRET: &str = "worker-secret-known-only-to-this-test";

    fn hierarchy() -> HierarchyLedgerSnapshot {
        let mut hierarchy = HierarchyLedgerSnapshot::default();
        hierarchy.effective_categories.insert(
            "coordinator".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        hierarchy.effective_categories.insert(
            "worker".to_string(),
            RoleCategory::NonDelegatingTerminalWorker,
        );
        hierarchy
            .effective_categories
            .insert("researcher".to_string(), RoleCategory::ReadOnlyResearcher);
        hierarchy
    }

    fn launched_identities() -> Vec<LaunchedMessagingIdentity> {
        vec![
            LaunchedMessagingIdentity::new("coordinator", RoleCategory::DelegatingCoordinator),
            LaunchedMessagingIdentity::new("worker", RoleCategory::NonDelegatingTerminalWorker),
        ]
    }

    fn factory_with_known_secrets(directory: &Path) -> Result<SupervisorMessagingSessionFactory> {
        let mut secrets = [COORDINATOR_SECRET, WORKER_SECRET].into_iter();
        SupervisorMessagingSessionFactory::new_with_secret_generator(
            directory,
            &hierarchy(),
            &launched_identities(),
            |_| {
                secrets
                    .next()
                    .map(str::to_string)
                    .context("test secret generator was exhausted")
            },
        )
    }

    #[test]
    fn ledger_snapshot_is_the_only_broker_authority_binding() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let factory = factory_with_known_secrets(temporary.path())?;
        let coordinator = factory.capability_for("coordinator")?;
        let mut broker = factory.open_or_create()?;

        let envelope = broker.send_direct(&coordinator, "worker", json!({"task": "bounded"}))?;
        assert_eq!(envelope.sender_role, RoleCategory::DelegatingCoordinator);
        drop(broker);

        let durable = fs::read_to_string(temporary.path().join(SUPERVISOR_MESSAGING_STORE_NAME))?;
        assert!(durable.contains("researcher"));
        assert!(durable.contains("read_only_researcher"));
        assert!(factory.capability_for("researcher").is_err());
        Ok(())
    }

    #[test]
    fn each_launched_agent_receives_one_unique_memory_only_handle() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let factory = factory_with_known_secrets(temporary.path())?;

        let coordinator = factory.capability_for("coordinator")?;
        let worker = factory.capability_for("worker")?;
        assert_eq!(coordinator.agent_id(), "coordinator");
        assert_eq!(worker.agent_id(), "worker");
        assert_ne!(coordinator, worker);
        assert_eq!(factory.capabilities.len(), 2);
        assert_eq!(factory.registry.len(), 2);
        assert_eq!(factory.capability_for("worker")?, worker);
        Ok(())
    }

    #[test]
    fn one_factory_can_resume_the_same_durable_store() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let factory = factory_with_known_secrets(temporary.path())?;
        let coordinator = factory.capability_for("coordinator")?;
        let worker = factory.capability_for("worker")?;

        let (broker_instance_id, sent) = {
            let mut broker = factory.open_or_create()?;
            let broker_instance_id = broker.broker_instance_id().to_string();
            let sent = broker.send_direct(&coordinator, "worker", "resume-safe message")?;
            (broker_instance_id, sent)
        };
        let mut resumed = factory.open_or_create()?;
        assert_eq!(resumed.broker_instance_id(), broker_instance_id);
        assert_eq!(
            resumed
                .receive_next(&worker)?
                .context("resumed broker did not replay pending message")?
                .id,
            sent.id
        );
        Ok(())
    }

    #[test]
    fn unknown_duplicate_and_role_disagreeing_identities_are_refused_before_secrets() {
        let temporary = tempfile::tempdir().expect("temporary directory");
        let hierarchy = hierarchy();

        for identities in [
            vec![LaunchedMessagingIdentity::new(
                "unknown",
                RoleCategory::NonDelegatingTerminalWorker,
            )],
            vec![
                LaunchedMessagingIdentity::new("worker", RoleCategory::NonDelegatingTerminalWorker),
                LaunchedMessagingIdentity::new("worker", RoleCategory::NonDelegatingTerminalWorker),
            ],
            vec![LaunchedMessagingIdentity::new(
                "worker",
                RoleCategory::DelegatingCoordinator,
            )],
        ] {
            let calls = Cell::new(0);
            let error = SupervisorMessagingSessionFactory::new_with_secret_generator(
                temporary.path(),
                &hierarchy,
                &identities,
                |_| {
                    calls.set(calls.get() + 1);
                    Ok("must-not-be-generated".to_string())
                },
            )
            .expect_err("invalid launched identity must be refused");
            assert_eq!(calls.get(), 0, "credential generation preceded {error:#}");
        }
    }

    #[test]
    fn durable_and_debug_surfaces_contain_no_credential_secrets() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let factory = factory_with_known_secrets(temporary.path())?;
        let coordinator = factory.capability_for("coordinator")?;
        let worker = factory.capability_for("worker")?;
        let broker = factory.open_or_create()?;
        drop(broker);

        let debug = format!("{factory:?} {coordinator:?} {worker:?}");
        for secret in [COORDINATOR_SECRET, WORKER_SECRET] {
            assert!(!debug.contains(secret));
            for entry in fs::read_dir(temporary.path())? {
                let bytes = fs::read(entry?.path())?;
                assert!(!bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()));
            }
        }
        assert!(debug.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn start_assignment_messaging_rejects_authenticated_run_id_mismatch() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let run_directory = temporary.path().to_path_buf();
        let factory = factory_with_known_secrets(&run_directory)?;
        let authenticated_run_id = run_directory
            .file_name()
            .and_then(|name| name.to_str())
            .context("run directory must have a UTF-8 leaf name")?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), factory);
        }
        let mismatch = start_assignment_messaging(&run_directory, "not-that-run", "coordinator")
            .expect_err("mismatched run id must be refused before transport bind");
        assert!(mismatch
            .to_string()
            .contains("authenticated supervisor run binding"));
        let server =
            start_assignment_messaging(&run_directory, authenticated_run_id, "coordinator")?;
        drop(server);
        Ok(())
    }

    #[test]
    fn dispatch_rejects_unknown_operation_fields_before_broker_mutation() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let run_directory = temporary.path().to_path_buf();
        let factory = factory_with_known_secrets(&run_directory)?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), factory);
        }
        let error = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({"operation": "receive_next", "task_id": "stolen"}),
        )
        .expect_err("unknown operation fields must be refused");
        assert!(error
            .to_string()
            .contains("ill-typed or contains unknown fields"));
        Ok(())
    }

    #[test]
    fn unsafe_store_directories_and_path_escape_are_refused() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let file = temporary.path().join("not-a-directory");
        fs::write(&file, b"not a directory")?;
        assert!(SupervisorMessagingSessionFactory::new(
            &file,
            &hierarchy(),
            &launched_identities()
        )
        .is_err());

        let escaped = temporary.path().join("inside").join("..").join("outside");
        let error =
            SupervisorMessagingSessionFactory::new(&escaped, &hierarchy(), &launched_identities())
                .expect_err("parent-directory escape must be refused");
        assert!(format!("{error:#}").contains("path escape"));

        let directory_store_root = temporary.path().join("directory-store-root");
        fs::create_dir(&directory_store_root)?;
        fs::create_dir(directory_store_root.join(SUPERVISOR_MESSAGING_STORE_NAME))?;
        let directory_store = SupervisorMessagingSessionFactory::new(
            &directory_store_root,
            &hierarchy(),
            &launched_identities(),
        )?;
        assert!(directory_store.open_or_create().is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real = temporary.path().join("real-directory");
            let alias = temporary.path().join("symlink-directory");
            fs::create_dir(&real)?;
            symlink(&real, &alias)?;
            assert!(SupervisorMessagingSessionFactory::new(
                &alias,
                &hierarchy(),
                &launched_identities()
            )
            .is_err());

            let symlink_store_root = temporary.path().join("symlink-store-root");
            let outside_store = temporary.path().join("outside-store.jsonl");
            fs::create_dir(&symlink_store_root)?;
            fs::write(&outside_store, b"outside")?;
            symlink(
                &outside_store,
                symlink_store_root.join(SUPERVISOR_MESSAGING_STORE_NAME),
            )?;
            let symlink_store = SupervisorMessagingSessionFactory::new(
                &symlink_store_root,
                &hierarchy(),
                &launched_identities(),
            )?;
            assert!(symlink_store.open_or_create().is_err());
        }
        Ok(())
    }

    #[test]
    fn remaining_credential_capacity_decrements_with_dynamic_o1_admissions() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let initial_hierarchy = hierarchy();
        let initial_identities = launched_identities();
        let mut factory = SupervisorMessagingSessionFactory::new(
            temporary.path(),
            &initial_hierarchy,
            &initial_identities,
        )?;
        let initial_remaining = factory.remaining_credential_capacity();
        assert_eq!(
            initial_remaining,
            MessagingLimits::default().max_credentials.saturating_sub(
                initial_hierarchy
                    .effective_categories
                    .len()
                    .max(initial_identities.len())
            )
        );
        drop(factory.open_or_create()?);

        let dynamic: OrchestratorAssignment = serde_json::from_value(json!({
            "id": "o1-replan-r1-1-cap",
            "phase": "execution",
            "task": "Check messaging credential capacity",
            "assigned_paths": ["src/cap.rs"]
        }))?;
        factory.admit_dynamic_o1_assignments(1, &[dynamic])?;
        assert_eq!(
            factory.remaining_credential_capacity(),
            initial_remaining - 1
        );
        Ok(())
    }

    fn exchange_loopback(endpoint: &str, bearer: &str, request: Value) -> Result<Value> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        let mut stream = TcpStream::connect(endpoint).context("connect to peer advisory IPC")?;
        let mut encoded = serde_json::to_vec(&json!({
            "bearer": bearer,
            "request": request,
        }))?;
        encoded.push(b'\n');
        stream.write_all(&encoded)?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        serde_json::from_str(&line).context("parse peer advisory IPC response")
    }

    #[test]
    fn scoped_peer_advisory_bridge_provisions_bounds_and_isolates_wave_members() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let run_directory = temporary.path().to_path_buf();
        let authenticated_run_id = run_directory
            .file_name()
            .and_then(|name| name.to_str())
            .context("run directory must have a UTF-8 leaf name")?
            .to_string();

        let mut hierarchy = HierarchyLedgerSnapshot::default();
        hierarchy.effective_categories.insert(
            "coordinator".to_string(),
            RoleCategory::DelegatingCoordinator,
        );
        hierarchy
            .effective_categories
            .insert("shard-a".to_string(), RoleCategory::ReadOnlyResearcher);
        hierarchy
            .effective_categories
            .insert("shard-b".to_string(), RoleCategory::ReadOnlyResearcher);
        hierarchy
            .effective_categories
            .insert("outsider".to_string(), RoleCategory::ReadOnlyResearcher);
        let identities = vec![
            LaunchedMessagingIdentity::new("coordinator", RoleCategory::DelegatingCoordinator),
            LaunchedMessagingIdentity::new("shard-a", RoleCategory::ReadOnlyResearcher),
            LaunchedMessagingIdentity::new("shard-b", RoleCategory::ReadOnlyResearcher),
            LaunchedMessagingIdentity::new("outsider", RoleCategory::ReadOnlyResearcher),
        ];
        let mut secrets = [
            "bridge-coordinator-secret-001",
            "bridge-shard-a-secret-002",
            "bridge-shard-b-secret-003",
            "bridge-outsider-secret-004",
        ]
        .into_iter();
        let factory = SupervisorMessagingSessionFactory::new_with_secret_generator(
            &run_directory,
            &hierarchy,
            &identities,
            |_| {
                secrets
                    .next()
                    .map(str::to_string)
                    .context("secret iterator exhausted")
            },
        )?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), factory);
        }

        let peer_limits = PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 4,
            max_payload_bytes: 512,
            max_body_bytes: 256,
            max_unread_batch_messages: 2,
            max_unread_batch_bytes: 1024,
            ..PeerAdvisoryLimits::default()
        };
        let channel = provision_supervisor_peer_advisory_channel(
            &run_directory,
            "coordinator",
            "explore-1",
            ["coordinator", "shard-a", "shard-b"],
            ["coordinator", "shard-a", "shard-b"],
            peer_limits,
        )?;
        assert_eq!(channel.channel_id, "peer-advisory:explore-1");

        // Non-member outsider is refused fail-closed before IPC server creation.
        let outsider_err = start_scoped_peer_advisory_messaging(
            &run_directory,
            &authenticated_run_id,
            "outsider",
            "explore-1",
        )
        .expect_err("non-member must be refused scoped peer advisory binding");
        assert!(outsider_err.to_string().contains("not an admitted member"));

        // Admitted shard members get loopback-only scoped IPC servers.
        let server_a = start_scoped_peer_advisory_messaging(
            &run_directory,
            &authenticated_run_id,
            "shard-a",
            "explore-1",
        )?;
        let server_b = start_scoped_peer_advisory_messaging(
            &run_directory,
            &authenticated_run_id,
            "shard-b",
            "explore-1",
        )?;
        let env_a = server_a
            .launch()
            .environment_for(&authenticated_run_id, "shard-a")?;
        let env_b = server_b
            .launch()
            .environment_for(&authenticated_run_id, "shard-b")?;
        let (endpoint_a, token_a) = (&env_a[0].1, &env_a[1].1);
        let (endpoint_b, token_b) = (&env_b[0].1, &env_b[1].1);

        // Disallowed operations (create_channel, send_direct) and cross-channel access fail closed.
        let create_resp = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "create_channel",
                "channel_id": "rogue",
                "members": ["shard-a"],
                "publishers": ["shard-a"]
            }),
        )?;
        assert_eq!(create_resp["ok"], json!(false));

        let cross_channel = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "channel": "peer-advisory/other-wave",
                "advisory": {
                    "kind": "finding",
                    "body": "should be rejected"
                }
            }),
        )?;
        assert_eq!(cross_channel["ok"], json!(false));

        // Credential substring, host path (including run dir), and non-repo-relative paths fail closed.
        let secret_resp = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "finding",
                    "body": "leaked bridge-shard-b-secret-003"
                }
            }),
        )?;
        assert_eq!(secret_resp["ok"], json!(false));

        let host_path_resp = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "finding",
                    "body": format!("found under {}", run_directory.display())
                }
            }),
        )?;
        assert_eq!(host_path_resp["ok"], json!(false));

        let bad_path_resp = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "finding",
                    "body": "relative path violation",
                    "paths": ["../escape.rs"]
                }
            }),
        )?;
        assert_eq!(bad_path_resp["ok"], json!(false));

        // Valid publish, bounded unread read, retry, and explicit ack succeed end-to-end.
        let pub_resp = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "finding",
                    "body": "Root cause isolated in scheduler refresh loop",
                    "paths": ["crates/mars/src/supervise/scheduler.rs"],
                    "symbols": ["propagate_completed_assignment_field_guide"]
                }
            }),
        )?;
        assert_eq!(pub_resp["ok"], json!(true), "publish failed: {pub_resp}");
        let message_id = pub_resp["result"]["id"]
            .as_str()
            .context("published message id")?
            .to_string();

        // Over-limit unread batch request fails closed.
        let over_batch = exchange_loopback(
            endpoint_b,
            token_b,
            json!({
                "operation": "read_messages",
                "max_messages": 3
            }),
        )?;
        assert_eq!(over_batch["ok"], json!(false));

        let read_1 = exchange_loopback(
            endpoint_b,
            token_b,
            json!({
                "operation": "read_messages",
                "max_messages": 2
            }),
        )?;
        assert_eq!(read_1["ok"], json!(true), "read_messages failed: {read_1}");
        assert_eq!(
            read_1["result"]["channel"],
            json!("peer-advisory/explore-1")
        );
        assert_eq!(
            read_1["result"]["messages"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            read_1["result"]["messages"][0]["message_id"],
            json!(message_id)
        );
        assert_eq!(
            read_1["result"]["messages"][0]["delivery_attempt"],
            json!(1)
        );

        // Explicit ack clears the message from subsequent unread reads.
        let ack_resp = exchange_loopback(
            endpoint_b,
            token_b,
            json!({
                "operation": "acknowledge",
                "message_id": message_id
            }),
        )?;
        assert_eq!(ack_resp["ok"], json!(true));
        assert_eq!(ack_resp["result"], json!("acknowledged"));

        let read_2 = exchange_loopback(
            endpoint_b,
            token_b,
            json!({
                "operation": "read_messages"
            }),
        )?;
        assert_eq!(read_2["ok"], json!(true));
        assert_eq!(
            read_2["result"]["messages"].as_array().map(Vec::len),
            Some(0)
        );

        // Second message succeeds, third message hits per-lane chatter cap fail-closed.
        let pub_2 = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "question",
                    "body": "Did shard-b inspect reporting.rs?"
                }
            }),
        )?;
        assert_eq!(pub_2["ok"], json!(true));
        let pub_3 = exchange_loopback(
            endpoint_a,
            token_a,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "dead_end",
                    "body": "Should hit per-lane chatter limit"
                }
            }),
        )?;
        assert_eq!(pub_3["ok"], json!(false));

        drop(server_a);
        drop(server_b);
        Ok(())
    }

    #[test]
    fn generic_assignment_dispatcher_rejects_peer_advisory_channel_prefix_operations() -> Result<()>
    {
        let temporary = tempfile::tempdir()?;
        let run_directory = temporary.path().to_path_buf();
        let factory = factory_with_known_secrets(&run_directory)?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), factory);
        }

        // Generic create_channel on peer-advisory:* fails closed with ReservedPeerAdvisoryChannel.
        let create_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "create_channel",
                "channel_id": "peer-advisory:bypass",
                "members": ["coordinator", "worker"],
                "publishers": ["coordinator", "worker"]
            }),
        )
        .expect_err("generic create_channel must reject peer-advisory:*");
        assert!(matches!(
            create_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::ReservedPeerAdvisoryChannel { channel_id })
                if channel_id == "peer-advisory:bypass"
        ));

        // Provision legitimately via supervisor helper and publish one peer advisory.
        provision_supervisor_peer_advisory_channel(
            &run_directory,
            "coordinator",
            "wave-dispatch",
            ["coordinator", "worker"],
            ["coordinator", "worker"],
            PeerAdvisoryLimits::default(),
        )?;
        let published = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-dispatch",
                "advisory": {
                    "kind": "finding",
                    "body": "Bounded advisory message"
                }
            }),
        )?;
        assert!(published["id"].as_str().is_some());

        // Generic publish_channel and receive_next_from_channel fail closed on peer-advisory:*.
        let publish_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "publish_channel",
                "channel_id": "peer-advisory:wave-dispatch",
                "payload": {"bypass": "/Users/alice/secret"}
            }),
        )
        .expect_err("generic publish_channel must reject peer-advisory:*");
        assert!(matches!(
            publish_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::ReservedPeerAdvisoryChannel { channel_id })
                if channel_id == "peer-advisory:wave-dispatch"
        ));

        let receive_channel_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "worker",
            json!({
                "operation": "receive_next_from_channel",
                "channel_id": "peer-advisory:wave-dispatch"
            }),
        )
        .expect_err("generic receive_next_from_channel must reject peer-advisory:*");
        assert!(matches!(
            receive_channel_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::ReservedPeerAdvisoryChannel { channel_id })
                if channel_id == "peer-advisory:wave-dispatch"
        ));

        // Generic receive_next skips peer-advisory messages.
        let next = dispatch_assignment_messaging_operation(
            &run_directory,
            "worker",
            json!({"operation": "receive_next"}),
        )?;
        assert_eq!(next, Value::Null);

        // Typed read_messages still delivers the advisory with bounded batch semantics.
        let batch = dispatch_assignment_messaging_operation(
            &run_directory,
            "worker",
            json!({
                "operation": "read_messages",
                "channel": "peer-advisory/wave-dispatch",
                "max_messages": 4
            }),
        )?;
        assert_eq!(batch["messages"].as_array().map(Vec::len), Some(1));
        Ok(())
    }

    fn init_committed_git_repo(repo_path: &Path) -> Result<()> {
        let repo = git2::Repository::init(repo_path)?;
        fs::write(repo_path.join("README.md"), "# Test Repo\n")?;
        let mut index = repo.index()?;
        index.add_path(Path::new("README.md"))?;
        index.write()?;
        let tree_id = index.write_tree()?;
        let tree = repo.find_tree(tree_id)?;
        let sig = git2::Signature::now("mars test", "mars-test@example.invalid")?;
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])?;
        Ok(())
    }

    #[test]
    fn forbidden_host_prefixes_include_repo_root_and_linked_worktree_roots() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repo_root = temporary.path().join("main-repo");
        init_committed_git_repo(&repo_root)?;
        let linked_worktree = temporary.path().join("external-linked-wt");
        {
            let repo = crate::git_repository::open(&repo_root)?;
            repo.worktree("lane-1", &linked_worktree, None)?;
        }

        let run_directory = repo_root.join(".mars/o2/runs/run-host-prefixes");
        fs::create_dir_all(&run_directory)?;
        let factory = factory_with_known_secrets(&run_directory)?;
        let prefixes = factory.forbidden_host_prefixes();

        let canonical_repo = fs::canonicalize(&repo_root)?;
        let canonical_wt = fs::canonicalize(&linked_worktree)?;
        assert!(
            prefixes
                .iter()
                .any(|prefix| prefix == repo_root.to_string_lossy().as_ref()
                    || prefix == canonical_repo.to_string_lossy().as_ref()),
            "forbidden_host_prefixes must include repository root: {prefixes:?}"
        );
        assert!(
            prefixes.iter().any(
                |prefix| prefix == linked_worktree.to_string_lossy().as_ref()
                    || prefix == canonical_wt.to_string_lossy().as_ref()
            ),
            "forbidden_host_prefixes must include linked worktree root: {prefixes:?}"
        );

        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), factory);
        }
        provision_supervisor_peer_advisory_channel(
            &run_directory,
            "coordinator",
            "wave-roots",
            ["coordinator", "worker"],
            ["coordinator", "worker"],
            PeerAdvisoryLimits::default(),
        )?;

        for leaked_path in [&repo_root, &linked_worktree] {
            let err = dispatch_assignment_messaging_operation(
                &run_directory,
                "worker",
                json!({
                    "operation": "message",
                    "channel": "peer-advisory/wave-roots",
                    "advisory": {
                        "kind": "finding",
                        "body": format!("observed build dir {}", leaked_path.display())
                    }
                }),
            )
            .expect_err("leaked repo or worktree root must be rejected fail-closed");
            assert!(matches!(
                err.downcast_ref::<MessagingError>(),
                Some(MessagingError::PeerAdvisoryHostPathRejected { field: "body" })
            ));
            let path_err = dispatch_assignment_messaging_operation(
                &run_directory,
                "worker",
                json!({
                    "operation": "message",
                    "channel": "peer-advisory/wave-roots",
                    "advisory": {
                        "kind": "finding",
                        "body": "clean summary",
                        "paths": [format!("ref:{}/src/lib.rs", leaked_path.display())]
                    }
                }),
            )
            .expect_err("leaked root in advisory paths must be rejected fail-closed");
            assert!(matches!(
                path_err.downcast_ref::<MessagingError>(),
                Some(MessagingError::PeerAdvisoryHostPathRejected { field: "paths" })
            ));
        }
        Ok(())
    }

    #[test]
    fn peer_advisory_channel_recovers_exact_tight_limits_across_factory_reopen() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let run_directory = temporary.path().to_path_buf();
        let authenticated_run_id = run_directory
            .file_name()
            .and_then(|name| name.to_str())
            .context("run directory must have a UTF-8 leaf name")?
            .to_string();

        let initial_factory = factory_with_known_secrets(&run_directory)?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), initial_factory);
        }

        let tight_limits = PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 4,
            max_payload_bytes: 256,
            max_body_bytes: 120,
            max_unread_batch_messages: 1,
            max_unread_batch_bytes: 256,
            ..PeerAdvisoryLimits::default()
        };
        let provisioned = provision_supervisor_peer_advisory_channel(
            &run_directory,
            "coordinator",
            "wave-reopen",
            ["coordinator", "worker"],
            ["coordinator", "worker"],
            tight_limits,
        )?;
        assert_eq!(provisioned.channel_id, "peer-advisory:wave-reopen");
        assert_eq!(provisioned.peer_advisory_limits, Some(tight_limits));

        let first_msg = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-reopen",
                "advisory": {
                    "kind": "finding",
                    "body": "Pre-reopen advisory 1"
                }
            }),
        )?;
        let first_msg_id = first_msg["id"]
            .as_str()
            .context("published message id")?
            .to_string();
        dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-reopen",
                "advisory": {
                    "kind": "finding",
                    "body": "Pre-reopen advisory 2"
                }
            }),
        )?;

        // Simulate recovery with a fresh factory whose in-memory peer_advisory_channels
        // map is empty, backed by the same durable broker journal on disk.
        forget_supervisor_messaging_session_for_test(&run_directory)?;
        let recovered_factory = factory_with_known_secrets(&run_directory)?;
        {
            let mut sessions = run_sessions().lock().map_err(|_| {
                anyhow::anyhow!("supervisor messaging session registry is poisoned")
            })?;
            sessions.insert(run_directory.clone(), recovered_factory);
        }

        // Recovered session restores the exact persisted tight limits (never widening to defaults).
        let server = start_scoped_peer_advisory_messaging(
            &run_directory,
            &authenticated_run_id,
            "worker",
            "wave-reopen",
        )?;
        let env = server
            .launch()
            .environment_for(&authenticated_run_id, "worker")?;
        let (endpoint, bearer) = (&env[0].1, &env[1].1);

        // Over-tight-cap batch read (max_messages=2 > persisted max_unread_batch_messages=1) fails closed.
        let over_tight_batch = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "read_messages",
                "max_messages": 2
            }),
        )?;
        assert_eq!(over_tight_batch["ok"], json!(false));

        let read_resp = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "read_messages",
                "max_messages": 1
            }),
        )?;
        assert_eq!(
            read_resp["ok"],
            json!(true),
            "recovered read failed: {read_resp}"
        );
        assert_eq!(
            read_resp["result"]["messages"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            read_resp["result"]["messages"][0]["message_id"],
            json!(first_msg_id)
        );

        // Generic acknowledge cannot bypass peer-advisory channel binding.
        let generic_ack_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "worker",
            json!({
                "operation": "acknowledge",
                "message_id": first_msg_id
            }),
        )
        .expect_err("generic acknowledge must refuse peer-advisory messages");
        assert!(matches!(
            generic_ack_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::ReservedPeerAdvisoryChannel { .. })
        ));

        let ack_resp = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "acknowledge",
                "message_id": first_msg_id
            }),
        )?;
        assert_eq!(ack_resp["ok"], json!(true));

        // 3rd message from coordinator must still be rejected by persisted max_messages_per_lane=2!
        let third_coord_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "coordinator",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-reopen",
                "advisory": {
                    "kind": "finding",
                    "body": "3rd message must fail closed after recovery"
                }
            }),
        )
        .expect_err("persisted max_messages_per_lane=2 must reject 3rd message after reopen");
        assert!(matches!(
            third_coord_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::PeerAdvisoryLaneMessageLimitExceeded { limit: 2, .. })
        ));

        // Over-tight body size (121 > persisted max_body_bytes=120) must still be rejected.
        let over_tight_body = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "coverage_update",
                    "body": "x".repeat(121)
                }
            }),
        )?;
        assert_eq!(over_tight_body["ok"], json!(false));

        // Valid within-limit publish from worker still succeeds.
        let post_reopen_pub = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "coverage_update",
                    "body": "Post-reopen advisory within tight caps"
                }
            }),
        )?;
        assert_eq!(
            post_reopen_pub["ok"],
            json!(true),
            "post-reopen publish failed: {post_reopen_pub}"
        );

        let metrics = snapshot_peer_advisory_metrics(&run_directory)?.context("metrics")?;
        assert_eq!(metrics.published_messages, 1);
        assert_eq!(metrics.chatter_limit_rejections, 1);
        assert_eq!(metrics.batch_limit_rejections, 1);
        assert_eq!(metrics.acknowledged_messages, 1);

        drop(server);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_advisory_channel_recovers_exact_tight_limits_after_session_restart() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repo_root = temporary.path().join("recovery-repo");
        init_committed_git_repo(&repo_root)?;

        let run_id = RunId::new("peer-advisory-recovery")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo_root,
            crate::artifacts::RunArtifactFamily::Supervise,
            run_id.clone(),
            "peer-advisory-recovery-test",
        )?;
        let run_directory = writer.run_dir().to_path_buf();
        let plan: SupervisorPlan = serde_json::from_value(json!({
            "version": 1,
            "goal": "Verify peer-advisory channel recovery across session restarts",
            "assignments": [
                {
                    "id": "parent-coord",
                    "phase": "execution",
                    "task": "Coordinate recovery wave",
                    "assigned_paths": ["src/lib.rs"],
                    "worker_assignments": [
                        {
                            "id": "worker-1",
                            "task": "Lane 1",
                            "assigned_paths": ["src/lib.rs"]
                        }
                    ]
                }
            ]
        }))?;
        let metadata = SupervisorPlanMetadata::default();
        initialize_supervisor_messaging_session(&mut writer, &plan, &metadata)?;

        let tight_limits = PeerAdvisoryLimits {
            max_messages_per_lane: 2,
            max_messages_per_run: 4,
            max_payload_bytes: 256,
            max_body_bytes: 120,
            max_unread_batch_messages: 1,
            max_unread_batch_bytes: 256,
            ..PeerAdvisoryLimits::default()
        };
        let provisioned = provision_supervisor_peer_advisory_channel(
            &run_directory,
            "parent-coord",
            "wave-recover",
            ["parent-coord", "worker-1"],
            ["parent-coord", "worker-1"],
            tight_limits,
        )?;
        assert_eq!(provisioned.channel_id, "peer-advisory:wave-recover");
        assert_eq!(provisioned.peer_advisory_limits, Some(tight_limits));

        let first_msg = dispatch_assignment_messaging_operation(
            &run_directory,
            "parent-coord",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-recover",
                "advisory": {
                    "kind": "finding",
                    "body": "Pre-restart advisory 1"
                }
            }),
        )?;
        let first_msg_id = first_msg["id"]
            .as_str()
            .context("published message id")?
            .to_string();
        dispatch_assignment_messaging_operation(
            &run_directory,
            "parent-coord",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-recover",
                "advisory": {
                    "kind": "finding",
                    "body": "Pre-restart advisory 2"
                }
            }),
        )?;

        // Simulate process restart by dropping the in-memory session and recovering from disk.
        forget_supervisor_messaging_session_for_test(&run_directory)?;
        recover_supervisor_messaging_session(&run_directory)?;

        // Recovered session restores exact persisted tight limits without widening to defaults.
        let server = start_scoped_peer_advisory_messaging(
            &run_directory,
            run_id.as_str(),
            "worker-1",
            "wave-recover",
        )?;
        let env = server
            .launch()
            .environment_for(run_id.as_str(), "worker-1")?;
        let (endpoint, bearer) = (&env[0].1, &env[1].1);

        let over_tight_batch = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "read_messages",
                "max_messages": 2
            }),
        )?;
        assert_eq!(over_tight_batch["ok"], json!(false));

        let read_resp = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "read_messages",
                "max_messages": 1
            }),
        )?;
        assert_eq!(
            read_resp["ok"],
            json!(true),
            "recovered read failed: {read_resp}"
        );
        assert_eq!(
            read_resp["result"]["messages"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            read_resp["result"]["messages"][0]["message_id"],
            json!(first_msg_id)
        );

        let ack_resp = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "acknowledge",
                "message_id": first_msg_id
            }),
        )?;
        assert_eq!(ack_resp["ok"], json!(true));

        let third_coord_err = dispatch_assignment_messaging_operation(
            &run_directory,
            "parent-coord",
            json!({
                "operation": "message",
                "channel": "peer-advisory/wave-recover",
                "advisory": {
                    "kind": "finding",
                    "body": "3rd message must fail closed after restart"
                }
            }),
        )
        .expect_err("persisted max_messages_per_lane=2 must reject 3rd message after restart");
        assert!(matches!(
            third_coord_err.downcast_ref::<MessagingError>(),
            Some(MessagingError::PeerAdvisoryLaneMessageLimitExceeded { limit: 2, .. })
        ));

        let post_restart_pub = exchange_loopback(
            endpoint,
            bearer,
            json!({
                "operation": "message",
                "advisory": {
                    "kind": "coverage_update",
                    "body": "Post-restart advisory succeeds under persisted tight caps"
                }
            }),
        )?;
        assert_eq!(
            post_restart_pub["ok"],
            json!(true),
            "post-restart publish failed: {post_restart_pub}"
        );

        drop(server);
        Ok(())
    }
}
