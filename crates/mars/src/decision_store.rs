//! Repository-authenticated snapshot persistence for [`DecisionRegistry`].
//!
//! The in-memory registry remains the coordination substrate. This store is the
//! repository-bound seam that writes and reloads its validated
//! [`DecisionRegistrySnapshot`] through the shared authenticated snapshot
//! journal. Persist fails closed when overlapping-scope records still need
//! reconciliation. First-key consumer registration is a separate compile-time
//! wiring step outside this module.

pub use crate::follow_up_queue::DecisionFollowUpCandidate;
use crate::{
    artifacts::{
        repository_auth_writer, repository_authenticator_key_only,
        state_auth::{
            validate_repository_binding, AuthenticationDomain, BoundStateLock,
            RepositoryAuthBinding, RepositoryAuthenticator,
        },
    },
    authenticated_snapshot::{AuthenticatedSnapshot, AuthenticatedSnapshotStore, SnapshotSpec},
    decision_claim::{
        detect_decision_contradictions, DecisionClaim, DecisionClaimStatus,
        DecisionReconciliationOutcome, DecisionRecord, DecisionRegistry, DecisionRegistrySnapshot,
        DecisionScope, DecisionSupersessionOutcome,
    },
    decision_ref::{
        collect_tracked_decision_invalidation_report, DecisionInvalidationReport, DecisionRef,
    },
    follow_up_queue::decision_invalidation_follow_up_candidates_with_truncation,
    safe_state::SafeRoot,
    state_journal::JournalSpec,
    supervise::{
        escalation::{
            decision_invalidation_escalation_proposals_with_truncation, EscalationProposal,
        },
        AgentRole,
    },
};
use anyhow::{bail, Context, Result};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use std::path::{Path, PathBuf};

/// Structured downstream invalidation targets produced when a decision changes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionPropagationReport {
    pub invalidation: DecisionInvalidationReport,
    pub follow_up_candidates: Vec<DecisionFollowUpCandidate>,
    pub follow_up_candidates_truncated: bool,
    pub escalation_proposals: Vec<EscalationProposal>,
    pub escalation_proposals_truncated: bool,
    pub truncated: bool,
}

/// Result of resolving an open claim together with downstream invalidation propagation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionResolveWithPropagation {
    pub record: DecisionRecord,
    pub propagation: DecisionPropagationReport,
}

/// Result of reconciling an existing decision together with downstream invalidation propagation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionReconciliationWithPropagation {
    pub outcome: DecisionReconciliationOutcome,
    pub propagation: DecisionPropagationReport,
}

/// Result of superseding a decision together with downstream invalidation propagation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSupersessionWithPropagation {
    pub outcome: DecisionSupersessionOutcome,
    pub propagation: DecisionPropagationReport,
}

/// Direct child of Git-common `maco/state` reserved for decision-registry snapshots.
pub const DECISION_STORE_STATE_NAMESPACE: &str = "authenticated-decision-registry-v1";

const DECISION_STORE_LOGICAL_ID: &str = "decision-registry";
pub(crate) const DECISION_STORE_ROOT_LOCK: &str = ".authenticated-decision-registry.lock";
pub(crate) const DECISION_STORE_OPERATION_LOCK: &str = "decision-registry-operation-v1.lock";
const DECISION_STORE_STATE_VERSION: u32 = 1;
const MAX_DECISION_REGISTRY_CLAIMS: usize = 4_096;
const MAX_DECISION_REGISTRY_RECORDS: usize = 4_096;
const MAX_DECISION_STATE_BYTES: u64 = 512 * 1024;
const MAX_DECISION_SNAPSHOT_RECORD_BYTES: u64 = 768 * 1024;
const MAX_DECISION_JOURNAL_BYTES: u64 = 96 * 1024 * 1024;
const SNAPSHOT_ROLLOVER_INTERVAL: u64 = 128;

pub(crate) enum DecisionRegistrySnapshotSpec {}

impl JournalSpec for DecisionRegistrySnapshotSpec {
    const FORMAT_VERSION: u32 = 1;
    const NAMESPACE: &'static str = "authenticated_decision_registry";
    const ROOT_NAME: &'static str = DECISION_STORE_STATE_NAMESPACE;
    const ROOT_LOCK_NAME: &'static str = DECISION_STORE_ROOT_LOCK;
    const INSTANCE_LOCK_NAME: &'static str = ".decision-registry-snapshot.lock";
    const HEAD_FILE_NAME: &'static str = ".head.json";
    const RECORD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0authenticated-decision-registry-record\0v1\0");
    const HEAD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0authenticated-decision-registry-head\0v1\0");
    const MAX_RECORDS: usize = 128;
    const MAX_RECORD_BYTES: u64 = MAX_DECISION_SNAPSHOT_RECORD_BYTES;
    const MAX_TOTAL_BYTES: u64 = MAX_DECISION_JOURNAL_BYTES;
    const MAX_PHASE_BYTES: usize = 32;
    const MAX_SUBJECT_BYTES: usize = 64;
    const MAX_INSTANCE_ID_BYTES: usize = 128;
}

impl SnapshotSpec for DecisionRegistrySnapshotSpec {
    const SNAPSHOT_FORMAT_VERSION: u32 = 1;
    const LOCATOR_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0authenticated-decision-registry-locator\0v1\0");
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedDecisionRegistryState {
    version: u32,
    snapshot_revision: u64,
    repository: RepositoryAuthBinding,
    registry: DecisionRegistrySnapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedDecisionRegistryStateWire {
    version: u32,
    snapshot_revision: u64,
    repository: RepositoryAuthBinding,
    registry: DecisionRegistrySnapshot,
}

impl<'de> Deserialize<'de> for AuthenticatedDecisionRegistryState {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AuthenticatedDecisionRegistryStateWire::deserialize(deserializer)?;
        let state = Self {
            version: wire.version,
            snapshot_revision: wire.snapshot_revision,
            repository: wire.repository,
            registry: wire.registry,
        };
        validate_state_structure(&state).map_err(D::Error::custom)?;
        Ok(state)
    }
}

/// Repository-authenticated decision-registry store rooted in the Git common
/// directory, shared by the primary and linked worktrees.
#[derive(Debug, Clone)]
pub struct DecisionStore {
    repo_path: PathBuf,
}

impl DecisionStore {
    /// Migration reads the explicitly selected authenticated root, never the
    /// ordinary selector (which may already point at a pending destination).
    pub(crate) fn migration_load_registry(
        authenticator: RepositoryAuthenticator,
    ) -> Result<Option<DecisionRegistry>> {
        if !authenticator
            .state_root()
            .direct_child_exists(DECISION_STORE_STATE_NAMESPACE)?
        {
            authenticator.verify_epoch()?;
            return Ok(None);
        }
        let binding = authenticator.binding().clone();
        let history = AuthenticatedSnapshotStore::<DecisionRegistrySnapshotSpec, serde_json::Value>::migration_export(
            authenticator,
            DECISION_STORE_LOGICAL_ID,
        )?;
        let mut latest = None;
        for snapshot in history {
            let typed = AuthenticatedSnapshot {
                version: snapshot.version,
                generation: snapshot.generation,
                token: snapshot.token,
                value: serde_json::from_value::<AuthenticatedDecisionRegistryState>(
                    snapshot.value,
                )?,
            };
            validate_authenticated_snapshot(&typed, &binding)?;
            latest = Some(DecisionRegistry::from_snapshot(typed.value.registry)?);
        }
        Ok(latest)
    }

    /// Opens or creates the authenticated decision-registry snapshot.
    pub fn open(repo_path: impl AsRef<Path>) -> Result<Self> {
        let store = Self {
            repo_path: discover_repository_path(repo_path.as_ref())?,
        };
        store.ensure_initialized()?;
        Ok(store)
    }

    /// Opens an existing snapshot without creating a key, namespace, lock, or
    /// recovery write. Malformed or over-bounds authenticated state fails
    /// closed before a handle is returned.
    pub fn open_existing(repo_path: impl AsRef<Path>) -> Result<Option<Self>> {
        let repo = crate::git_repository::discover(repo_path.as_ref()).with_context(|| {
            format!(
                "failed to discover repository from {}",
                repo_path.as_ref().display()
            )
        })?;
        if crate::repository_state::existing_shared_path(&repo)?.is_none() {
            return Ok(None);
        }
        let common_root = SafeRoot::open_existing(repo.commondir())
            .context("Git common directory is not safely reachable for decision-registry query")?;
        let (state_root, context) = crate::repository_state::open_shared_control_for(&repo, false)?;
        if !state_root.direct_child_exists(DECISION_STORE_STATE_NAMESPACE)? {
            if let Some(context) = &context {
                context.revalidate()?;
            }
            return Ok(None);
        }
        common_root.verify()?;
        state_root.verify()?;
        let store = Self {
            repo_path: repo
                .workdir()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| repo.path().to_path_buf()),
        };
        store.read_state()?;
        if let Some(context) = context {
            context.revalidate()?;
        }
        Ok(Some(store))
    }

    /// Reloads the in-memory registry from the authenticated snapshot.
    pub fn load_registry(&self) -> Result<DecisionRegistry> {
        let state = self.read_state()?;
        DecisionRegistry::from_snapshot(state.registry)
            .context("authenticated decision registry snapshot is invalid")
    }

    /// Persists a registry snapshot. Overlapping-scope records with different
    /// resolutions are refused so contradictions cannot become durable.
    pub fn persist_registry(&self, registry: &DecisionRegistry) -> Result<()> {
        refuse_unreconciled_registry(registry)?;
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        let state_root = authenticator.state_root().clone();
        let operation_lock = BoundStateLock::acquire(&state_root, DECISION_STORE_OPERATION_LOCK)?;
        let result = self.write_registry_snapshot(authenticator, registry);
        finish_operation(result, operation_lock.verify(&state_root))
    }

    /// Planner-facing authenticated claim. Duplicate open owners fail closed.
    pub fn claim_open(
        &self,
        question_key: impl AsRef<str>,
        question: impl AsRef<str>,
        owning_assignment: impl AsRef<str>,
    ) -> Result<DecisionClaim> {
        let question_key = question_key.as_ref().to_string();
        let question = question.as_ref().to_string();
        let owning_assignment = owning_assignment.as_ref().to_string();
        self.mutate_registry(|registry| {
            registry
                .claim_open(&question_key, &question, &owning_assignment)
                .map_err(Into::into)
        })
    }

    /// Planner-facing authenticated resolve. Overlapping different resolutions
    /// fail closed before the snapshot becomes durable.
    pub fn resolve_claim(
        &self,
        question_key: impl AsRef<str>,
        deciding_assignment: impl AsRef<str>,
        resolution: impl AsRef<str>,
        scope: DecisionScope,
    ) -> Result<DecisionRecord> {
        let question_key = question_key.as_ref().to_string();
        let deciding_assignment = deciding_assignment.as_ref().to_string();
        let resolution = resolution.as_ref().to_string();
        self.mutate_registry(|registry| {
            registry
                .resolve_claim(
                    &question_key,
                    &deciding_assignment,
                    &resolution,
                    scope.clone(),
                )
                .map_err(Into::into)
        })
    }

    /// Resolves an open claim and immediately scans tracked source citations
    /// for `question_key`, emitting structured invalidation targets, bounded
    /// follow-up candidates, and escalation proposals for any stale citing files.
    pub fn resolve_claim_with_propagation(
        &self,
        question_key: impl AsRef<str>,
        deciding_assignment: impl AsRef<str>,
        resolution: impl AsRef<str>,
        scope: DecisionScope,
        origin_role: AgentRole,
    ) -> Result<DecisionResolveWithPropagation> {
        let record = self.resolve_claim(question_key, deciding_assignment, resolution, scope)?;
        let propagation = self.propagate_invalidation_for_decision(
            record.question_key(),
            None,
            Some(record.resolution()),
            record.deciding_assignment(),
            origin_role,
        )?;
        Ok(DecisionResolveWithPropagation {
            record,
            propagation,
        })
    }

    /// Reconciles an existing claim or resolved record to a new resolution,
    /// preserving the previous active record's scope when `scope` is `None`,
    /// persists the contradiction-checked snapshot, and automatically emits
    /// downstream invalidation targets, bounded follow-up candidates, and
    /// escalation proposals for tracked source files carrying stale citations.
    pub fn reconcile_decision(
        &self,
        question_key: impl AsRef<str>,
        deciding_assignment: impl AsRef<str>,
        new_resolution: impl AsRef<str>,
        scope: Option<DecisionScope>,
        origin_role: AgentRole,
    ) -> Result<DecisionReconciliationWithPropagation> {
        let question_key = question_key.as_ref().to_string();
        let deciding_assignment = deciding_assignment.as_ref().to_string();
        let new_resolution = new_resolution.as_ref().to_string();
        let outcome = self.mutate_registry(|registry| {
            registry
                .reconcile_decision(
                    &question_key,
                    &deciding_assignment,
                    &new_resolution,
                    scope.clone(),
                )
                .map_err(Into::into)
        })?;
        let propagation = self.propagate_invalidation_for_decision(
            &outcome.question_key,
            outcome.previous_resolution.as_deref(),
            Some(outcome.new_resolution.as_str()),
            outcome.record.deciding_assignment(),
            origin_role,
        )?;
        Ok(DecisionReconciliationWithPropagation {
            outcome,
            propagation,
        })
    }

    /// Supersedes an existing claim or resolved record (optionally replacing it
    /// with a reconciled resolution and scope), persists the authenticated
    /// snapshot, and automatically emits downstream invalidation targets,
    /// bounded follow-up candidates, and escalation proposals for stale citing files.
    pub fn supersede_decision(
        &self,
        question_key: impl AsRef<str>,
        deciding_assignment: impl AsRef<str>,
        new_resolution: Option<&str>,
        scope: Option<DecisionScope>,
        origin_role: AgentRole,
    ) -> Result<DecisionSupersessionWithPropagation> {
        let question_key = question_key.as_ref().to_string();
        let deciding_assignment = deciding_assignment.as_ref().to_string();
        let replacement = new_resolution.map(str::to_string);
        let outcome = self.mutate_registry(|registry| {
            registry
                .supersede_decision(
                    &question_key,
                    &deciding_assignment,
                    replacement.as_deref(),
                    scope.clone(),
                )
                .map_err(Into::into)
        })?;
        let propagation = self.propagate_invalidation_for_decision(
            &outcome.question_key,
            outcome.previous_resolution.as_deref(),
            outcome.new_resolution.as_deref(),
            &deciding_assignment,
            origin_role,
        )?;
        Ok(DecisionSupersessionWithPropagation {
            outcome,
            propagation,
        })
    }

    /// Read-only propagation recomputation for a persisted decision question.
    ///
    /// Inspects the saved `DecisionStore` snapshot without mutating state and
    /// recomputes the [`DecisionPropagationReport`] for `question_key` so
    /// operators and supervisors can recover cleanly if a prior propagation
    /// scan failed after persisting a decision update.
    pub fn recompute_invalidation_for_question(
        &self,
        question_key: impl AsRef<str>,
        origin_role: AgentRole,
    ) -> Result<DecisionPropagationReport> {
        let normalized_key = DecisionRef::new(question_key.as_ref())
            .context("invalid decision question_key for invalidation recomputation")?
            .question_key()
            .to_string();
        let snapshot = self.load_registry()?.snapshot()?;
        let claim = snapshot
            .claims
            .iter()
            .find(|claim| claim.question_key() == normalized_key);
        let record = snapshot
            .records
            .iter()
            .rev()
            .find(|record| record.question_key() == normalized_key);

        if claim.is_none() && record.is_none() {
            bail!(
                "decision question key '{}' is not registered in DecisionStore",
                normalized_key
            );
        }

        let (new_resolution, deciding_assignment) = match (claim, record) {
            (Some(claim), _)
                if matches!(
                    claim.status(),
                    DecisionClaimStatus::Open | DecisionClaimStatus::Superseded
                ) =>
            {
                (None, claim.owning_assignment().to_string())
            }
            (_, Some(record)) => (
                Some(record.resolution().to_string()),
                record.deciding_assignment().to_string(),
            ),
            (Some(claim), None) => (
                claim.resolution().map(str::to_string),
                claim.owning_assignment().to_string(),
            ),
            (None, None) => {
                bail!(
                    "decision question key '{}' is not registered in DecisionStore",
                    normalized_key
                );
            }
        };

        self.propagate_invalidation_for_decision(
            &normalized_key,
            None,
            new_resolution.as_deref(),
            &deciding_assignment,
            origin_role,
        )
    }

    /// Queries tracked source files citing `question_key` whose resolution is
    /// stale relative to `new_resolution` (or all citing files when
    /// `new_resolution` is `None`) and constructs bounded downstream
    /// invalidation targets, follow-up candidates, and escalation proposals.
    pub fn propagate_invalidation_for_decision(
        &self,
        question_key: &str,
        previous_resolution: Option<&str>,
        new_resolution: Option<&str>,
        deciding_assignment: &str,
        origin_role: AgentRole,
    ) -> Result<DecisionPropagationReport> {
        let invalidation = collect_tracked_decision_invalidation_report(
            &self.repo_path,
            question_key,
            previous_resolution,
            new_resolution,
            deciding_assignment,
        )?;
        let (follow_up_candidates, follow_up_candidates_truncated) =
            decision_invalidation_follow_up_candidates_with_truncation(&invalidation)?;
        let (escalation_proposals, escalation_proposals_truncated) =
            decision_invalidation_escalation_proposals_with_truncation(&invalidation, origin_role)?;
        let truncated = invalidation.truncated
            || follow_up_candidates_truncated
            || escalation_proposals_truncated;
        Ok(DecisionPropagationReport {
            invalidation,
            follow_up_candidates,
            follow_up_candidates_truncated,
            escalation_proposals,
            escalation_proposals_truncated,
            truncated,
        })
    }

    fn mutate_registry<T>(&self, op: impl FnOnce(&DecisionRegistry) -> Result<T>) -> Result<T> {
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        let state_root = authenticator.state_root().clone();
        let operation_lock = BoundStateLock::acquire(&state_root, DECISION_STORE_OPERATION_LOCK)?;
        let result = (|| {
            let registry = self.load_registry()?;
            let value = op(&registry)?;
            refuse_unreconciled_registry(&registry)?;
            let authenticator = repository_authenticator_key_only(&self.repo_path)?;
            self.write_registry_snapshot(authenticator, &registry)?;
            Ok(value)
        })();
        finish_operation(result, operation_lock.verify(&state_root))
    }

    fn write_registry_snapshot(
        &self,
        authenticator: RepositoryAuthenticator,
        registry: &DecisionRegistry,
    ) -> Result<()> {
        let snapshot = registry
            .snapshot()
            .context("failed to snapshot decision registry")?;
        let mut store = self.open_store_with_authenticator(authenticator)?;
        let mut value = store.current().value.clone();
        value.registry = snapshot;
        let revision = value
            .snapshot_revision
            .checked_add(1)
            .context("decision-registry snapshot revision exhausted")?;
        value.snapshot_revision = revision;
        validate_state_structure(&value)?;

        if revision % SNAPSHOT_ROLLOVER_INTERVAL == 0 {
            let rollover_authenticator = repository_authenticator_key_only(&self.repo_path)?;
            store = store.rollover(rollover_authenticator, revision, value)?;
        } else {
            store.commit(revision, value)?;
        }
        self.validate_store(&store)
    }

    fn ensure_initialized(&self) -> Result<()> {
        let writer = repository_auth_writer(&self.repo_path)?;
        let authenticator = writer.into_authenticator()?;
        let state_root = authenticator.state_root().clone();
        let operation_lock = BoundStateLock::acquire(&state_root, DECISION_STORE_OPERATION_LOCK)?;
        let result = (|| {
            if AuthenticatedSnapshotStore::<
                DecisionRegistrySnapshotSpec,
                AuthenticatedDecisionRegistryState,
            >::initialized(&authenticator, DECISION_STORE_LOGICAL_ID)?
            {
                let store =
                    AuthenticatedSnapshotStore::<
                        DecisionRegistrySnapshotSpec,
                        AuthenticatedDecisionRegistryState,
                    >::open_instance(authenticator, DECISION_STORE_LOGICAL_ID)?;
                return self.validate_store(&store);
            }
            let initial = AuthenticatedDecisionRegistryState {
                version: DECISION_STORE_STATE_VERSION,
                snapshot_revision: 1,
                repository: authenticator.binding().clone(),
                registry: DecisionRegistrySnapshot::default(),
            };
            validate_state_structure(&initial)?;
            let store = AuthenticatedSnapshotStore::<
                DecisionRegistrySnapshotSpec,
                AuthenticatedDecisionRegistryState,
            >::create(authenticator, DECISION_STORE_LOGICAL_ID, 1, initial)?;
            self.validate_store(&store)
        })();
        finish_operation(result, operation_lock.verify(&state_root))
    }

    fn open_store_with_authenticator(
        &self,
        authenticator: RepositoryAuthenticator,
    ) -> Result<
        AuthenticatedSnapshotStore<
            DecisionRegistrySnapshotSpec,
            AuthenticatedDecisionRegistryState,
        >,
    > {
        let store =
            AuthenticatedSnapshotStore::open_instance(authenticator, DECISION_STORE_LOGICAL_ID)?;
        self.validate_store(&store)?;
        Ok(store)
    }

    fn read_state(&self) -> Result<AuthenticatedDecisionRegistryState> {
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        let repository = authenticator.binding().clone();
        let snapshot = AuthenticatedSnapshotStore::<
            DecisionRegistrySnapshotSpec,
            AuthenticatedDecisionRegistryState,
        >::read_existing_current(authenticator, DECISION_STORE_LOGICAL_ID)?;
        validate_authenticated_snapshot(&snapshot, &repository)?;
        Ok(snapshot.value)
    }

    fn validate_store(
        &self,
        store: &AuthenticatedSnapshotStore<
            DecisionRegistrySnapshotSpec,
            AuthenticatedDecisionRegistryState,
        >,
    ) -> Result<()> {
        validate_authenticated_snapshot(store.current(), &store.identity().repository)
    }
}

fn validate_authenticated_snapshot(
    snapshot: &AuthenticatedSnapshot<AuthenticatedDecisionRegistryState>,
    repository: &RepositoryAuthBinding,
) -> Result<()> {
    if snapshot.value.version != DECISION_STORE_STATE_VERSION
        || snapshot.value.snapshot_revision != snapshot.generation
        || snapshot.value.snapshot_revision != snapshot.token
        || &snapshot.value.repository != repository
    {
        bail!("authenticated decision-registry snapshot binding or revision is inconsistent");
    }
    validate_state_structure(&snapshot.value)
}

fn validate_state_structure(state: &AuthenticatedDecisionRegistryState) -> Result<()> {
    if state.version != DECISION_STORE_STATE_VERSION || state.snapshot_revision == 0 {
        bail!("authenticated decision-registry state has an invalid version or revision");
    }
    validate_repository_binding(&state.repository)?;
    if state.registry.claims.len() > MAX_DECISION_REGISTRY_CLAIMS {
        bail!(
            "authenticated decision-registry state exceeds its {} claim bound",
            MAX_DECISION_REGISTRY_CLAIMS
        );
    }
    if state.registry.records.len() > MAX_DECISION_REGISTRY_RECORDS {
        bail!(
            "authenticated decision-registry state exceeds its {} record bound",
            MAX_DECISION_REGISTRY_RECORDS
        );
    }
    DecisionRegistry::from_snapshot(state.registry.clone())
        .context("authenticated decision registry snapshot is invalid")?;
    let encoded = serde_json::to_vec(state)
        .context("failed to size authenticated decision-registry state")?;
    if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_DECISION_STATE_BYTES {
        bail!(
            "authenticated decision-registry state exceeds its {} byte bound",
            MAX_DECISION_STATE_BYTES
        );
    }
    Ok(())
}

fn refuse_unreconciled_registry(registry: &DecisionRegistry) -> Result<()> {
    let report = registry
        .reconciliation_report()
        .context("failed to inspect decision registry reconciliation state")?;
    if report.reconciliation_needed {
        bail!(
            "decision registry persist refused because reconciliation_needed is true; overlapping-scope records require reconciliation"
        );
    }
    let snapshot = registry
        .snapshot()
        .context("failed to snapshot decision registry")?;
    if detect_decision_contradictions(&snapshot.records).reconciliation_needed {
        bail!(
            "decision registry persist refused because reconciliation_needed is true; overlapping-scope records require reconciliation"
        );
    }
    Ok(())
}

fn discover_repository_path(repo_path: &Path) -> Result<PathBuf> {
    let repository = crate::git_repository::discover(repo_path)
        .with_context(|| format!("failed to discover repository from {}", repo_path.display()))?;
    Ok(repository
        .workdir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repository.path().to_path_buf()))
}

fn finish_operation<T>(result: Result<T>, verification: Result<()>) -> Result<T> {
    match (result, verification) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(lock_error)) => Err(lock_error),
        (Err(error), Err(lock_error)) => Err(error.context(format!(
            "decision-registry operation also lost its stable lock-path binding: {lock_error:#}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_claim::{DecisionRecord, DecisionScope};
    use git2::Repository;

    fn repository() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("temporary repository");
        Repository::init(temp.path()).expect("initialize repository");
        let path = temp.path().to_path_buf();
        (temp, path)
    }

    fn scope(modules: &[&str], symbols: &[&str], topics: &[&str]) -> DecisionScope {
        DecisionScope::new(
            modules.iter().map(|value| (*value).to_string()),
            symbols.iter().map(|value| (*value).to_string()),
            topics.iter().map(|value| (*value).to_string()),
        )
        .expect("valid test scope")
    }

    fn record(
        question_key: &str,
        resolution: &str,
        assignment: &str,
        scope: DecisionScope,
    ) -> DecisionRecord {
        DecisionRecord::new(question_key, resolution, assignment, scope)
            .expect("valid test decision record")
    }

    /// Reuses the overlapping-scope different-resolution case from decision_claim tests.
    fn contradictory_registry() -> DecisionRegistry {
        DecisionRegistry::from_snapshot(DecisionRegistrySnapshot {
            claims: Vec::new(),
            records: vec![
                record(
                    "api.transport",
                    "Use HTTP",
                    "planner-a",
                    scope(&["api"], &["client::send"], &["public-contract"]),
                ),
                record(
                    "api.protocol",
                    "Use a local socket",
                    "planner-b",
                    scope(
                        &["api"],
                        &["client::send", "server::receive"],
                        &["public-contract"],
                    ),
                ),
            ],
        })
        .expect("contradictory registry is representable in memory")
    }

    #[cfg(unix)]
    #[test]
    fn persist_round_trips_open_and_resolved_claim() {
        let (_temp, repo) = repository();
        let store = DecisionStore::open(&repo).expect("open decision store");
        let registry = DecisionRegistry::new();
        registry
            .claim_open(
                "api.transport",
                "Which transport should the API use?",
                "planner-a",
            )
            .expect("open claim");
        registry
            .resolve_claim(
                "api.transport",
                "planner-a",
                "Use HTTP",
                scope(&["api"], &[], &[]),
            )
            .expect("resolve claim");

        store
            .persist_registry(&registry)
            .expect("persist reconciled registry");

        let reopened = DecisionStore::open(&repo).expect("reopen decision store");
        let loaded = reopened.load_registry().expect("load persisted registry");
        assert_eq!(
            loaded.snapshot().expect("loaded snapshot"),
            registry.snapshot().expect("source snapshot")
        );
    }

    #[cfg(unix)]
    #[test]
    fn claim_open_and_resolve_claim_are_the_authenticated_planner_writer() {
        let (_temp, repo) = repository();
        let store = DecisionStore::open(&repo).expect("open decision store");
        store
            .claim_open(
                "api.transport",
                "Which transport should the API use?",
                "planner-a",
            )
            .expect("planner claim_open");
        let conflict = store
            .claim_open(
                "api.transport",
                "Should the API use HTTP or a local socket?",
                "planner-b",
            )
            .expect_err("open claim is exclusive");
        assert!(
            format!("{conflict:#}").contains("already open under assignment planner-a"),
            "conflicting ownership must fail closed: {conflict:#}"
        );
        let record = store
            .resolve_claim(
                "api.transport",
                "planner-a",
                "Use HTTP",
                scope(&["api"], &[], &[]),
            )
            .expect("planner resolve_claim");
        assert_eq!(record.question_key(), "api.transport");
        assert_eq!(record.resolution(), "Use HTTP");
        assert_eq!(record.deciding_assignment(), "planner-a");

        store
            .claim_open(
                "api.protocol",
                "Which protocol should overlapping API work use?",
                "planner-b",
            )
            .expect("second question can be claimed");
        let overlapping = store
            .resolve_claim(
                "api.protocol",
                "planner-b",
                "Use a local socket",
                scope(&["api"], &[], &[]),
            )
            .expect_err("overlapping different resolution must not persist");
        assert!(
            format!("{overlapping:#}").contains("reconciliation_needed"),
            "inconsistent resolutions must be refused before they become durable: {overlapping:#}"
        );

        let loaded = DecisionStore::open(&repo)
            .expect("reopen")
            .load_registry()
            .expect("load");
        let snapshot = loaded.snapshot().expect("snapshot");
        assert_eq!(snapshot.records.len(), 1);
        assert_eq!(snapshot.records[0].question_key(), "api.transport");
        assert_eq!(snapshot.records[0].resolution(), "Use HTTP");
        assert!(snapshot.claims.iter().any(|claim| {
            claim.question_key() == "api.transport"
                && claim.status() == crate::decision_claim::DecisionClaimStatus::Resolved
        }));
        assert!(
            snapshot
                .claims
                .iter()
                .any(|claim| claim.question_key() == "api.protocol"
                    && claim.status() == crate::decision_claim::DecisionClaimStatus::Open),
            "refused overlapping resolve must leave the second question open for reconciliation"
        );
    }

    #[test]
    fn persist_refuses_overlapping_scope_different_resolution_records() {
        let registry = contradictory_registry();
        assert!(
            registry
                .reconciliation_report()
                .expect("reconciliation report")
                .reconciliation_needed
        );

        // The reconciliation gate runs before repository authentication, so a
        // contradictory registry is refused without opening durable state.
        let store = DecisionStore {
            repo_path: PathBuf::from("decision-registry-unbound"),
        };
        let error = store
            .persist_registry(&registry)
            .expect_err("contradictory registry must not persist");
        assert!(
            format!("{error:#}").contains("reconciliation_needed"),
            "persist error should name the fail-closed reconciliation gate: {error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn persist_refuse_leaves_initialized_store_empty() {
        let (_temp, repo) = repository();
        let store = DecisionStore::open(&repo).expect("open decision store");
        store
            .persist_registry(&contradictory_registry())
            .expect_err("contradictory registry must not persist");
        let loaded = store
            .load_registry()
            .expect("store remains readable after refused persist");
        assert_eq!(
            loaded.snapshot().expect("empty snapshot"),
            DecisionRegistrySnapshot::default()
        );
    }

    #[test]
    fn open_existing_without_store_returns_none_and_creates_nothing() {
        let (_temp, repo) = repository();
        let mars_root = repo.join(".git").join("maco");
        let state_root = mars_root.join("state");

        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
        assert!(
            !mars_root.exists(),
            "open_existing must not create Git-common mars state"
        );
        assert!(
            !state_root.exists(),
            "open_existing must not create the authenticated state root"
        );
        assert!(
            !state_root.join(DECISION_STORE_STATE_NAMESPACE).exists(),
            "open_existing must not create the decision-registry namespace"
        );
    }

    #[test]
    fn tracked_citation_propagation_emits_bounded_follow_ups_and_escalations() {
        let (_temp, repo) = repository();
        let git_repo = Repository::open(&repo).expect("open git repo");
        std::fs::create_dir_all(repo.join("src/api")).expect("mkdir api");
        std::fs::create_dir_all(repo.join("src/cli")).expect("mkdir cli");
        std::fs::write(
            repo.join("src/api/client.rs"),
            "// MARS_DECISION_REF(api.transport=http_v1)\npub fn send() {}\n",
        )
        .expect("write client");
        std::fs::write(
            repo.join("src/cli/runner.rs"),
            "pub fn run() {\n    // MARS_DECISION_REF(api.transport=http_v1)\n}\n",
        )
        .expect("write cli");
        std::fs::write(
            repo.join("src/api/fresh.rs"),
            "// MARS_DECISION_REF(api.transport=http_v2)\npub fn fresh() {}\n",
        )
        .expect("write fresh");

        let mut index = git_repo.index().expect("open index");
        for path in ["src/api/client.rs", "src/cli/runner.rs", "src/api/fresh.rs"] {
            index.add_path(Path::new(path)).expect("stage file");
        }
        index.write().expect("write index");

        let store = DecisionStore { repo_path: repo };
        let propagation = store
            .propagate_invalidation_for_decision(
                "api.transport",
                Some("http_v1"),
                Some("http_v2"),
                "planner-reconcile",
                AgentRole::ChildOrchestrator,
            )
            .expect("propagate invalidation");
        assert_eq!(propagation.invalidation.total_stale_citations, 2);
        assert_eq!(
            propagation.invalidation.target_paths,
            vec![
                "src/api/client.rs".to_string(),
                "src/cli/runner.rs".to_string()
            ]
        );
        assert_eq!(propagation.follow_up_candidates.len(), 2);
        assert_eq!(propagation.escalation_proposals.len(), 2);
        assert!(propagation
            .escalation_proposals
            .iter()
            .all(|proposal| proposal.blocking));

        let superseded_propagation = store
            .propagate_invalidation_for_decision(
                "api.transport",
                Some("http_v2"),
                None,
                "planner-retire",
                AgentRole::Supervisor,
            )
            .expect("propagate supersession");
        assert_eq!(superseded_propagation.invalidation.total_stale_citations, 3);
        assert_eq!(superseded_propagation.invalidation.target_paths.len(), 3);
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "creating the repository key needs Linux"
    )]
    fn reconcile_and_supersede_detect_stale_tracked_citations_and_emit_downstream_work() {
        let (_temp, repo) = repository();
        let git_repo = Repository::open(&repo).expect("open git repo");
        std::fs::create_dir_all(repo.join("src/api")).expect("mkdir api");
        std::fs::create_dir_all(repo.join("src/cli")).expect("mkdir cli");
        std::fs::write(
            repo.join("src/api/client.rs"),
            "// MARS_DECISION_REF(api.transport=http_v1)\npub fn send() {}\n",
        )
        .expect("write client");
        std::fs::write(
            repo.join("src/cli/runner.rs"),
            "pub fn run() {\n    // MARS_DECISION_REF(api.transport=http_v1)\n}\n",
        )
        .expect("write cli");
        std::fs::write(
            repo.join("src/api/fresh.rs"),
            "// MARS_DECISION_REF(api.transport=http_v2)\npub fn fresh() {}\n",
        )
        .expect("write fresh");

        let mut index = git_repo.index().expect("open index");
        for path in ["src/api/client.rs", "src/cli/runner.rs", "src/api/fresh.rs"] {
            index.add_path(Path::new(path)).expect("stage file");
        }
        index.write().expect("write index");

        let store = DecisionStore::open(&repo).expect("open decision store");
        store
            .claim_open("api.transport", "Which transport?", "planner-a")
            .expect("claim open");
        store
            .resolve_claim(
                "api.transport",
                "planner-a",
                "http_v1",
                scope(&["api"], &[], &[]),
            )
            .expect("initial resolve");

        // Reconcile to http_v2 with scope=None (preserving prior scope):
        // client.rs and runner.rs become stale; fresh.rs already matches.
        let reconciled = store
            .reconcile_decision(
                "api.transport",
                "planner-reconcile",
                "http_v2",
                None,
                AgentRole::ChildOrchestrator,
            )
            .expect("reconcile decision");
        assert_eq!(
            reconciled.outcome.record.scope(),
            &scope(&["api"], &[], &[])
        );

        // Read-only invalidations recomputation inspects the current persisted
        // snapshot without mutating state (so `previous_resolution` is `None`,
        // while stale target paths, sites, and downstream IDs match).
        let recomputed = store
            .recompute_invalidation_for_question("api.transport", AgentRole::ChildOrchestrator)
            .expect("recompute invalidations");
        assert_eq!(recomputed.invalidation.previous_resolution, None);
        assert_eq!(
            recomputed.invalidation.new_resolution.as_deref(),
            Some("http_v2")
        );
        assert_eq!(
            recomputed.invalidation.target_paths,
            reconciled.propagation.invalidation.target_paths
        );
        assert_eq!(
            recomputed.invalidation.stale_sites,
            reconciled.propagation.invalidation.stale_sites
        );
        let expected_recomputed = store
            .propagate_invalidation_for_decision(
                "api.transport",
                None,
                Some("http_v2"),
                "planner-reconcile",
                AgentRole::ChildOrchestrator,
            )
            .expect("propagate current persisted decision state");
        assert_eq!(recomputed, expected_recomputed);
        assert_eq!(
            recomputed
                .follow_up_candidates
                .iter()
                .map(|c| (&c.candidate_id, &c.assigned_paths, &c.stale_sites))
                .collect::<Vec<_>>(),
            reconciled
                .propagation
                .follow_up_candidates
                .iter()
                .map(|c| (&c.candidate_id, &c.assigned_paths, &c.stale_sites))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            recomputed
                .escalation_proposals
                .iter()
                .map(|p| (&p.proposal_id, &p.suggested_paths, p.blocking))
                .collect::<Vec<_>>(),
            reconciled
                .propagation
                .escalation_proposals
                .iter()
                .map(|p| (&p.proposal_id, &p.suggested_paths, p.blocking))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            reconciled.outcome.previous_resolution.as_deref(),
            Some("http_v1")
        );
        assert_eq!(reconciled.outcome.new_resolution, "http_v2");
        assert_eq!(reconciled.propagation.invalidation.total_stale_citations, 2);
        assert_eq!(
            reconciled.propagation.invalidation.target_paths,
            vec![
                "src/api/client.rs".to_string(),
                "src/cli/runner.rs".to_string()
            ]
        );
        assert_eq!(reconciled.propagation.follow_up_candidates.len(), 2);
        assert_eq!(reconciled.propagation.escalation_proposals.len(), 2);
        assert!(reconciled
            .propagation
            .escalation_proposals
            .iter()
            .all(|proposal| proposal.blocking));

        // Supersede without replacement: all 3 tracked citing files become stale.
        let superseded = store
            .supersede_decision(
                "api.transport",
                "planner-retire",
                None,
                None,
                AgentRole::Supervisor,
            )
            .expect("supersede decision");
        assert_eq!(superseded.outcome.new_resolution, None);
        assert_eq!(superseded.propagation.invalidation.total_stale_citations, 3);
        assert_eq!(superseded.propagation.invalidation.target_paths.len(), 3);
        assert!(!superseded.propagation.follow_up_candidates.is_empty());
        assert!(!superseded.propagation.escalation_proposals.is_empty());
    }
}
