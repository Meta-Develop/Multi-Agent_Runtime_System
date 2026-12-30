#[cfg(target_os = "linux")]
fn bounded_association_failure(pid: u32) -> WorktreeTargetLiveness {
    bounded_association_failure_with_cause(pid, WorktreeTargetLivenessCause::ReadFailed)
}

#[cfg(target_os = "linux")]
fn bounded_association_failure_with_cause(
    pid: u32,
    cause: WorktreeTargetLivenessCause,
) -> WorktreeTargetLiveness {
    WorktreeTargetLiveness::Unknown(target_liveness_evidence(
        Some(pid),
        WorktreeTargetLivenessSource::ProcessFileDescriptor,
        cause,
    ))
}

#[cfg(target_os = "linux")]
fn normalize_proc_target_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {
                normalized.push(Path::new(std::path::MAIN_SEPARATOR_STR));
            }
            std::path::Component::Normal(segment) => normalized.push(segment),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            std::path::Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

#[cfg(not(target_os = "linux"))]
fn worktree_target_liveness(_target: &WorktreeGcTarget) -> WorktreeTargetLiveness {
    WorktreeTargetLiveness::Unknown(target_liveness_evidence(
        None,
        WorktreeTargetLivenessSource::Platform,
        WorktreeTargetLivenessCause::Unsupported,
    ))
}

fn prune_unregistered_worktree_directories(
    repo: &Repository,
    worktree_root: &Path,
    registered_names: &BTreeSet<String>,
    dry_run: bool,
    machine_global_retention: Option<&MachineGlobalRetentionBinding>,
    report: &mut WorktreeGcReport,
) -> Result<()> {
    if !path_entry_exists(worktree_root)? {
        return Ok(());
    }
    let root = SafeRoot::open_existing(worktree_root)?;
    let git_registered = git_registered_worktree_names(repo, root.path())?;
    let mut orphans = Vec::new();
    for child_name in root.direct_child_names_bounded(MAX_MANAGED_RECORDS)? {
        if is_reserved_worktree_root_child(&child_name) {
            continue;
        }
        let Some(name) = child_name.to_str() else {
            bail!("managed worktree root contains a non-UTF-8 child name");
        };
        if normalize_agent_id(name)? != name {
            bail!("managed worktree root contains a noncanonical child name: {name}");
        }
        if registered_names.contains(name) || git_registered.contains(name) {
            continue;
        }
        let path = root.direct_child(&child_name)?;
        orphans.push((name.to_string(), path));
    }
    if orphans.is_empty() {
        return Ok(());
    }
    if dry_run {
        for (name, path) in orphans {
            report.orphan_removed_count = report
                .orphan_removed_count
                .checked_add(1)
                .context("worktree GC orphan count overflowed")?;
            report.entries.push(WorktreeGcEntry {
                name,
                branch: None,
                path,
                status: WorktreeGcStatus::OrphanWouldPrune,
                reason: WorktreeGcReason::UnregisteredOrphan,
                target_path: None,
                target_liveness: None,
                apparent_worktree_bytes: None,
                apparent_target_bytes: None,
                untracked_paths: Vec::new(),
                gate_denial: None,
                retention_operation_id: None,
            });
        }
        return Ok(());
    }

    let binding = machine_global_retention.context(
        "destructive worktree orphan GC requires an explicit machine-global config/root binding",
    )?;
    let store = MachineGlobalStore::open_config(&binding.config)
        .context("failed to open machine-global binding for worktree orphan GC")?;
    let targets = orphans
        .iter()
        .map(|(_, path)| {
            store
                .coordinate_for_existing_directory(&binding.root_id, path)
                .map(DestructiveTargetInput::Declared)
        })
        .collect::<Result<Vec<_>>>()
        .context("worktree orphan GC target is outside the reviewed machine-global root")?;
    match store.quarantine(&binding.owner, &binding.correction_correlation_id, targets)? {
        GateOutcome::Allowed(operation) => {
            let operation_id = operation.id;
            report.orphan_removed_count = report
                .orphan_removed_count
                .checked_add(orphans.len())
                .context("worktree GC orphan count overflowed")?;
            for (name, path) in orphans {
                report.entries.push(WorktreeGcEntry {
                    name,
                    branch: None,
                    path,
                    status: WorktreeGcStatus::OrphanQuarantined,
                    reason: WorktreeGcReason::UnregisteredOrphan,
                    target_path: None,
                    target_liveness: None,
                    apparent_worktree_bytes: None,
                    apparent_target_bytes: None,
                    untracked_paths: Vec::new(),
                    gate_denial: None,
                    retention_operation_id: Some(operation_id),
                });
            }
        }
        GateOutcome::Denied(denial) => {
            report.protected_count = report
                .protected_count
                .checked_add(orphans.len())
                .context("worktree GC protected count overflowed")?;
            for (name, path) in orphans {
                report.entries.push(WorktreeGcEntry {
                    name,
                    branch: None,
                    path,
                    status: WorktreeGcStatus::Protected,
                    reason: WorktreeGcReason::MachineGlobalGate,
                    target_path: None,
                    target_liveness: None,
                    apparent_worktree_bytes: None,
                    apparent_target_bytes: None,
                    untracked_paths: Vec::new(),
                    gate_denial: Some(denial.clone()),
                    retention_operation_id: None,
                });
            }
        }
    }
    Ok(())
}

fn git_registered_worktree_names(
    repo: &Repository,
    worktree_root: &Path,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let list = repo.worktrees().context("failed to list Git worktrees")?;
    for index in 0..list.len() {
        let Some(name) = list
            .get(index)
            .context("failed to read Git worktree name")?
        else {
            continue;
        };
        let worktree = repo
            .find_worktree(name)
            .with_context(|| format!("failed to inspect Git worktree '{name}'"))?;
        let path = match fs::canonicalize(worktree.path()) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to resolve Git worktree path {}",
                        worktree.path().display()
                    )
                })
            }
        };
        if path.parent() == Some(worktree_root) {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("Git-registered worktree has a non-UTF-8 child name")?;
            if normalize_agent_id(name)? != name {
                bail!("Git-registered worktree has a noncanonical child name: {name}");
            }
            names.insert(name.to_string());
        }
    }
    Ok(names)
}

fn git_registered_worktree_names_for_reconciliation(
    repo: &Repository,
    worktree_root: &Path,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let list = repo
        .worktrees()
        .context("failed to list Git worktrees during startup reconciliation")?;
    if list.len() > MAX_MANAGED_RECORDS {
        bail!("startup reconciliation exceeds its bounded Git registration limit");
    }
    for index in 0..list.len() {
        let Some(name) = list
            .get(index)
            .context("failed to read a Git worktree name during startup reconciliation")?
        else {
            continue;
        };
        let worktree = repo.find_worktree(name).with_context(|| {
            format!("failed to inspect Git worktree '{name}' during startup reconciliation")
        })?;
        let path = match fs::canonicalize(worktree.path()) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to resolve Git worktree path {} during startup reconciliation",
                        worktree.path().display()
                    )
                })
            }
        };
        if path.parent() == Some(worktree_root) {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("Git-registered worktree has a non-UTF-8 child name")?;
            if normalize_agent_id(name)? != name {
                bail!("Git-registered worktree has a noncanonical child name: {name}");
            }
            names.insert(name.to_string());
        }
    }
    Ok(names)
}

fn unix_now_nanos() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    i64::try_from(duration.as_nanos()).context("current Unix time exceeds supported range")
}

struct VerifiedManagedWorktree {
    path: PathBuf,
    branch_oid: Oid,
}

fn verified_worktree_record(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
) -> Result<WorktreeRecord> {
    if binding.creation_lock_pending {
        bail!(
            "managed worktree '{}' still has an incomplete creation lock",
            binding.name
        );
    }
    let verified = verify_managed_worktree_binding(repo, repository, binding, false)?;
    let worktree = repo
        .find_worktree(&binding.name)
        .with_context(|| format!("managed worktree '{}' is not registered", binding.name))?;
    worktree
        .validate()
        .with_context(|| format!("managed worktree '{}' failed Git validation", binding.name))?;
    let registered_name = worktree
        .name()
        .context("managed worktree registration name is not valid UTF-8")?;
    if registered_name != Some(binding.name.as_str()) {
        bail!("managed worktree registration name changed");
    }
    let registered_path = fs::canonicalize(worktree.path()).with_context(|| {
        format!(
            "failed to resolve registered path for managed worktree '{}'",
            binding.name
        )
    })?;
    if registered_path != verified.path {
        bail!(
            "managed worktree '{}' Git registration points outside its verified binding",
            binding.name
        );
    }
    Ok(WorktreeRecord {
        name: binding.name.clone(),
        path: verified.path,
        branch: binding.branch.clone(),
    })
}

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};

/// Same-process FIFO admission ahead of `managed_worktrees.lock`.
///
/// Callers in this process take a permit before the kernel lock. Other
/// processes stay ordered only by that kernel lock.
struct ManagedRegistryAdmission {
    state: Mutex<ManagedRegistryAdmissionState>,
    cv: Condvar,
    verified_tail: Mutex<Option<VerifiedSnapshotTail<AuthenticatedManagedState>>>,
}

struct ManagedRegistryAdmissionState {
    next_ticket: u64,
    active: bool,
    queue: VecDeque<u64>,
}

enum ManagedRegistryAdmissionKind {
    Disarmed,
    Queued(u64),
    Active,
}

/// RAII admission hold. Drop cancels a queued ticket or releases the active
/// permit. The queue mutex must already be unlocked.
struct ManagedRegistryAdmissionPermit {
    queue: Arc<ManagedRegistryAdmission>,
    kind: ManagedRegistryAdmissionKind,
}

const RECENT_ADMISSION_CACHE_LIMIT: usize = 16;

struct ManagedRegistryAdmissionRegistry {
    queues: BTreeMap<(u64, u64), Weak<ManagedRegistryAdmission>>,
    recent: VecDeque<Arc<ManagedRegistryAdmission>>,
}

fn managed_registry_admission_queues() -> &'static Mutex<ManagedRegistryAdmissionRegistry> {
    static QUEUES: OnceLock<Mutex<ManagedRegistryAdmissionRegistry>> = OnceLock::new();
    QUEUES.get_or_init(|| {
        Mutex::new(ManagedRegistryAdmissionRegistry {
            queues: BTreeMap::new(),
            recent: VecDeque::new(),
        })
    })
}

fn touch_recent_admission(
    recent: &mut VecDeque<Arc<ManagedRegistryAdmission>>,
    queue: &Arc<ManagedRegistryAdmission>,
) {
    if let Some(pos) = recent.iter().position(|existing| Arc::ptr_eq(existing, queue)) {
        recent.remove(pos);
    }
    recent.push_back(Arc::clone(queue));
    while recent.len() > RECENT_ADMISSION_CACHE_LIMIT {
        recent.pop_front();
    }
}

fn managed_registry_admission_queue(
    root: &SafeRoot,
) -> Result<std::sync::Arc<ManagedRegistryAdmission>> {
    let identity = root.identity();
    let key = (identity.device, identity.file);
    let queues = managed_registry_admission_queues();
    let mut registry = match queues.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let guard = poisoned.into_inner();
            queues.clear_poison();
            guard
        }
    };
    // Drop dead queues only. An alive queue for this root is never replaced.
    registry.queues.retain(|_, weak| weak.strong_count() > 0);
    if let Some(alive) = registry.queues.get(&key).and_then(Weak::upgrade) {
        touch_recent_admission(&mut registry.recent, &alive);
        return Ok(alive);
    }
    let created = Arc::new(ManagedRegistryAdmission {
        state: Mutex::new(ManagedRegistryAdmissionState {
            next_ticket: 0,
            active: false,
            queue: VecDeque::new(),
        }),
        cv: Condvar::new(),
        verified_tail: Mutex::new(None),
    });
    registry.queues.insert(key, Arc::downgrade(&created));
    touch_recent_admission(&mut registry.recent, &created);
    Ok(created)
}

fn managed_registry_admission_timed_out(path: &Path) -> anyhow::Error {
    anyhow::Error::msg(format!(
        "timed out waiting for managed worktree registry lock {}",
        path.display()
    ))
}

fn managed_registry_admission_poisoned() -> anyhow::Error {
    anyhow::Error::msg("managed worktree registry admission queue is poisoned")
}

fn managed_registry_lock_remaining(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

fn allocate_admission_ticket(state: &mut ManagedRegistryAdmissionState) -> Result<u64> {
    let ticket = state.next_ticket;
    state.next_ticket = ticket
        .checked_add(1)
        .context("managed worktree registry admission ticket overflowed")?;
    Ok(ticket)
}

impl ManagedRegistryAdmission {
    fn lock_queue(&self) -> Result<MutexGuard<'_, ManagedRegistryAdmissionState>> {
        match self.state.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.state.clear_poison();
                Err(managed_registry_admission_poisoned())
            }
        }
    }

    fn acquire(
        self: &std::sync::Arc<Self>,
        deadline: Instant,
        path: &Path,
    ) -> Result<ManagedRegistryAdmissionPermit> {
        let mut permit = ManagedRegistryAdmissionPermit::disarmed(Arc::clone(self));
        let ticket = {
            let mut state = self.lock_queue()?;
            if Instant::now() >= deadline {
                drop(state);
                return Err(managed_registry_admission_timed_out(path));
            }
            if !state.active && state.queue.is_empty() {
                state.active = true;
                permit.kind = ManagedRegistryAdmissionKind::Active;
                drop(state);
                return Ok(permit);
            }
            let ticket = allocate_admission_ticket(&mut state)?;
            state.queue.push_back(ticket);
            permit.kind = ManagedRegistryAdmissionKind::Queued(ticket);
            drop(state);
            ticket
        };

        loop {
            let mut state = self.lock_queue()?;
            // Expired waiters leave before a late grant. Spurious wakeups and
            // `wait_timeout` both recheck this predicate.
            if Instant::now() >= deadline {
                drop(state);
                return Err(managed_registry_admission_timed_out(path));
            }
            if !state.active && state.queue.front().copied() == Some(ticket) {
                state.queue.pop_front();
                state.active = true;
                permit.kind = ManagedRegistryAdmissionKind::Active;
                drop(state);
                return Ok(permit);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.cv.wait_timeout(state, remaining) {
                Ok((guard, _wakeup)) => drop(guard),
                Err(poisoned) => {
                    drop(poisoned.into_inner());
                    return Err(managed_registry_admission_poisoned());
                }
            }
        }
    }

    fn try_acquire(self: &std::sync::Arc<Self>) -> Result<Option<ManagedRegistryAdmissionPermit>> {
        let mut permit = ManagedRegistryAdmissionPermit::disarmed(Arc::clone(self));
        let mut state = self.lock_queue()?;
        // A queued waiter stays ahead of a nonblocking caller.
        if state.active || !state.queue.is_empty() {
            drop(state);
            return Ok(None);
        }
        state.active = true;
        permit.kind = ManagedRegistryAdmissionKind::Active;
        drop(state);
        Ok(Some(permit))
    }

    fn cached_verified_tail(&self) -> Option<VerifiedSnapshotTail<AuthenticatedManagedState>> {
        match self.verified_tail.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                *guard = None;
                drop(guard);
                self.verified_tail.clear_poison();
                None
            }
        }
    }

    fn set_verified_tail(&self, tail: VerifiedSnapshotTail<AuthenticatedManagedState>) {
        let mut guard = match self.verified_tail.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_tail.clear_poison();
                guard
            }
        };
        *guard = Some(tail);
    }

    fn clear_verified_tail(&self) {
        let mut guard = match self.verified_tail.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_tail.clear_poison();
                guard
            }
        };
        *guard = None;
    }

    #[cfg(test)]
    fn queued_waiters(&self) -> Result<usize> {
        let state = self.lock_queue()?;
        Ok(state.queue.len())
    }
}

impl ManagedRegistryAdmissionPermit {
    fn disarmed(queue: Arc<ManagedRegistryAdmission>) -> Self {
        Self {
            queue,
            kind: ManagedRegistryAdmissionKind::Disarmed,
        }
    }

    fn release(&self, kind: ManagedRegistryAdmissionKind) {
        // A disarmed permit has nothing to undo. Locking here would deadlock if
        // Drop ran while this thread still held the queue mutex.
        if matches!(kind, ManagedRegistryAdmissionKind::Disarmed) {
            return;
        }
        let (mut state, poisoned) = match self.queue.state.lock() {
            Ok(guard) => (guard, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        match kind {
            ManagedRegistryAdmissionKind::Disarmed => {}
            ManagedRegistryAdmissionKind::Active => {
                state.active = false;
            }
            ManagedRegistryAdmissionKind::Queued(ticket) => {
                if let Some(index) = state.queue.iter().position(|queued| *queued == ticket) {
                    state.queue.remove(index);
                }
            }
        }
        self.queue.cv.notify_all();
        if poisoned {
            self.queue.state.clear_poison();
        }
    }
}

impl Drop for ManagedRegistryAdmissionPermit {
    fn drop(&mut self) {
        let kind = std::mem::replace(&mut self.kind, ManagedRegistryAdmissionKind::Disarmed);
        self.release(kind);
    }
}

impl std::fmt::Debug for ManagedRegistryAdmissionPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ManagedRegistryAdmissionPermit { .. }")
    }
}

impl ManagedWorktreeRegistryLock {
    fn new(
        lock: BoundStateLock,
        root_identity: FileIdentity,
        admission: ManagedRegistryAdmissionPermit,
    ) -> Self {
        Self {
            lock,
            root_identity,
            _admission: admission,
            verified_cache: Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn set_verified_cache(
        &self,
        registry: &ManagedWorktreeRegistry,
        incarnations: &BTreeMap<String, ManagedIncarnation>,
    ) {
        self.set_verified_cache_with_tail(registry, incarnations, None);
    }

    fn set_verified_cache_with_tail(
        &self,
        registry: &ManagedWorktreeRegistry,
        incarnations: &BTreeMap<String, ManagedIncarnation>,
        tail: Option<VerifiedSnapshotTail<AuthenticatedManagedState>>,
    ) {
        let mut guard = match self.verified_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_cache.clear_poison();
                guard
            }
        };
        *guard = Some(VerifiedManagedSnapshotCache {
            registry: registry.clone(),
            incarnations: incarnations.clone(),
            tail,
        });
    }

    fn take_verified_tail_and_clear_cache(
        &self,
    ) -> Option<VerifiedSnapshotTail<AuthenticatedManagedState>> {
        let mut guard = match self.verified_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_cache.clear_poison();
                guard
            }
        };
        guard.take().and_then(|cache| cache.tail)
    }

    fn clear_verified_cache(&self) {
        let _ = self.take_verified_tail_and_clear_cache();
    }

    fn shared_verified_tail(&self) -> Option<VerifiedSnapshotTail<AuthenticatedManagedState>> {
        self._admission.queue.cached_verified_tail()
    }

    fn set_shared_verified_tail(&self, tail: VerifiedSnapshotTail<AuthenticatedManagedState>) {
        self._admission.queue.set_verified_tail(tail);
    }

    fn clear_shared_verified_tail(&self) {
        self._admission.queue.clear_verified_tail();
    }

    fn cached_active_incarnation(&self, name: &str) -> Option<Option<ManagedIncarnation>> {
        let guard = match self.verified_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_cache.clear_poison();
                guard
            }
        };
        guard.as_ref().map(|cache| {
            cache
                .incarnations
                .get(name)
                .filter(|incarnation| incarnation.active)
                .cloned()
        })
    }

    fn cached_registry_matches(&self, registry: &ManagedWorktreeRegistry) -> Option<bool> {
        let guard = match self.verified_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                self.verified_cache.clear_poison();
                guard
            }
        };
        guard.as_ref().map(|cache| &cache.registry == registry)
    }
}

impl ManagedWorktreeRegistryStore {
    fn open(repo: &Repository) -> Result<Self> {
        let repository = managed_repository_binding(repo)?;
        let legacy_state_root = repository.common_dir.join("maco").join("state");
        let (state_root, context) =
            crate::repository_state::open_shared_control(&repository.common_dir, true)
                .with_context(|| {
                    format!(
                        "cannot safely open managed worktree state directory {}; refusing symbolic links and non-directory paths",
                        legacy_state_root.display()
                    )
                })?;
        // This store contains control records only. Child private Git execution
        // retains its separate gate in external_agent.
        if let Some(context) = &context {
            context.revalidate()?;
        }
        Ok(Self {
            repo_path: repo.workdir().unwrap_or_else(|| repo.path()).to_path_buf(),
            state_root,
            repository,
            context,
        })
    }

    fn open_existing(repo: &Repository) -> Result<Option<Self>> {
        let repository = managed_repository_binding(repo)?;
        if crate::repository_state::existing_shared_path(repo)?.is_none() {
            return Ok(None);
        }
        let (state_root, context) = crate::repository_state::open_shared_control_for(repo, false)?;
        Ok(Some(Self {
            repo_path: repo.workdir().unwrap_or_else(|| repo.path()).to_path_buf(),
            state_root,
            repository,
            context,
        }))
    }

    fn lock(&self) -> Result<ManagedWorktreeRegistryLock> {
        self.lock_with_timeout(MANAGED_WORKTREE_REGISTRY_LOCK_TIMEOUT)
    }

    fn lock_with_timeout(&self, timeout: Duration) -> Result<ManagedWorktreeRegistryLock> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("managed worktree registry lock timeout overflowed")?;
        self.state_root.verify()?;
        let lock_path = self.state_root.direct_child("managed_worktrees.lock")?;
        let admission = managed_registry_admission_queue(&self.state_root)?;
        let permit = admission.acquire(deadline, &lock_path)?;
        let Some(remaining) = managed_registry_lock_remaining(deadline) else {
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        };
        let lock = KernelStateLock::acquire_direct_with_timeout(
            &self.state_root,
            "managed_worktrees.lock",
            remaining,
        )?;
        if managed_registry_lock_remaining(deadline).is_none() {
            drop(lock);
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        }
        let root_identity = self.state_root.identity().clone();
        let bound = ManagedWorktreeRegistryLock::new(
            BoundStateLock::from_lock(&self.state_root, lock)?,
            root_identity,
            permit,
        );
        self.verify_lock(&bound)?;
        Ok(bound)
    }

    fn lock_existing(&self) -> Result<ManagedWorktreeRegistryLock> {
        self.state_root.verify()?;
        let admission = managed_registry_admission_queue(&self.state_root)?;
        let permit = match admission.try_acquire()? {
            Some(permit) => permit,
            None => bail!("managed worktree registry is active elsewhere"),
        };
        let lock = match KernelStateLock::try_acquire_existing_exclusive_direct(
            &self.state_root,
            "managed_worktrees.lock",
        )? {
            ExistingExclusiveLock::Acquired(lock) => lock,
            ExistingExclusiveLock::Busy => {
                bail!("managed worktree registry is active elsewhere")
            }
            ExistingExclusiveLock::Missing => {
                bail!("authenticated managed worktree state is missing its stable registry lock")
            }
        };
        let root_identity = self.state_root.identity().clone();
        let bound = ManagedWorktreeRegistryLock::new(
            BoundStateLock::from_lock(&self.state_root, lock)?,
            root_identity,
            permit,
        );
        self.verify_lock(&bound)?;
        Ok(bound)
    }

    fn lock_existing_with_timeout(&self, timeout: Duration) -> Result<ManagedWorktreeRegistryLock> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("managed worktree registry lock timeout overflowed")?;
        self.state_root.verify()?;
        let lock_path = self.state_root.direct_child("managed_worktrees.lock")?;
        let admission = managed_registry_admission_queue(&self.state_root)?;
        let permit = admission.acquire(deadline, &lock_path)?;
        let Some(remaining) = managed_registry_lock_remaining(deadline) else {
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        };
        let lock = KernelStateLock::acquire_existing_direct_with_timeout(
            &self.state_root,
            "managed_worktrees.lock",
            remaining,
        )?;
        if managed_registry_lock_remaining(deadline).is_none() {
            drop(lock);
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        }
        let root_identity = self.state_root.identity().clone();
        let bound = ManagedWorktreeRegistryLock::new(
            BoundStateLock::from_lock(&self.state_root, lock)?,
            root_identity,
            permit,
        );
        self.verify_lock(&bound)?;
        Ok(bound)
    }

    fn load_existing_read_only(&self) -> Result<Option<ManagedWorktreeRegistry>> {
        Ok(self
            .load_existing_read_only_with_incarnations()?
            .map(|(registry, _)| registry))
    }

    fn load_existing_read_only_with_incarnations(
        &self,
    ) -> Result<
        Option<(
            ManagedWorktreeRegistry,
            BTreeMap<String, ManagedIncarnation>,
        )>,
    > {
        self.load_existing_read_only_with_incarnations_and_timeout(None)
    }

    fn load_existing_read_only_with_incarnations_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<
        Option<(
            ManagedWorktreeRegistry,
            BTreeMap<String, ManagedIncarnation>,
        )>,
    > {
        self.load_existing_read_only_with_incarnations_and_timeout(Some(timeout))
    }

    fn load_existing_read_only_with_incarnations_and_timeout(
        &self,
        lock_timeout: Option<Duration>,
    ) -> Result<
        Option<(
            ManagedWorktreeRegistry,
            BTreeMap<String, ManagedIncarnation>,
        )>,
    > {
        if let Some(context) = &self.context {
            context.revalidate()?;
        }
        if !self
            .state_root
            .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
        {
            if self
                .state_root
                .direct_child_exists("managed_worktrees.json")?
            {
                bail!("legacy managed worktree state requires explicit migration before read-only inspection");
            }
            if let Some(context) = &self.context {
                context.revalidate()?;
            }
            return Ok(None);
        }
        let lock = match lock_timeout {
            Some(timeout) => self.lock_existing_with_timeout(timeout)?,
            None => self.lock_existing()?,
        };
        let authenticator = self.open_authenticator()?;
        let auth_binding = authenticator.binding().clone();
        let snapshot = AuthenticatedSnapshotStore::<
            ManagedSnapshotSpec,
            AuthenticatedManagedState,
        >::read_existing_current(authenticator, MANAGED_LOGICAL_ID)?;
        self.validate_authenticated_snapshot(&snapshot, &auth_binding)?;
        let authenticator = self.open_authenticator()?;
        crate::state_migration::verify_legacy_retirement_existing::<ManagedSnapshotSpec>(
            &authenticator,
            "managed_worktrees",
            "managed_worktrees.json",
            snapshot.generation,
        )?;
        self.verify_lock(&lock)?;
        Ok(Some((snapshot.value.registry, snapshot.value.incarnations)))
    }

    fn open_authenticator(&self) -> Result<RepositoryAuthenticator> {
        RepositoryAuthenticator::open_existing_for_bound_common_dir(
            &self.repository.common_dir,
            &self.repository.common_dir_identity,
        )
    }

    fn incarnation_lease_is_busy(
        &self,
        name: &str,
        incarnation: &ManagedIncarnation,
    ) -> Result<bool> {
        let lease_name = managed_worktree_lease_name(name, incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(true);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Missing => Ok(false),
            ExistingExclusiveLock::Busy => Ok(true),
            ExistingExclusiveLock::Acquired(probe_lock) => {
                drop(probe_lock);
                Ok(false)
            }
        }
    }

    fn worktree_has_active_execution_lease_from_incarnations(
        &self,
        incarnations: &BTreeMap<String, ManagedIncarnation>,
        name: &str,
    ) -> Result<bool> {
        let Some(incarnation) = incarnations
            .get(name)
            .filter(|incarnation| incarnation.active)
        else {
            return Ok(false);
        };
        self.incarnation_lease_is_busy(name, incarnation)
    }

    fn operation_lease_is_busy_from_incarnations(
        &self,
        incarnations: &BTreeMap<String, ManagedIncarnation>,
        operation: &ManagedWorktreeOperation,
    ) -> Result<bool> {
        let Some(incarnation) = incarnations
            .get(&operation.name)
            .filter(|incarnation| incarnation.active)
        else {
            bail!(
                "managed worktree operation '{}' has no active signed incarnation",
                operation.name
            );
        };
        match operation.kind {
            ManagedWorktreeOperationKind::Create | ManagedWorktreeOperationKind::Remove => {
                self.incarnation_lease_is_busy(&operation.name, incarnation)
            }
        }
    }

    fn try_acquire_shared_worktree_read_lock(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<(KernelStateLock, ManagedProcessLease)> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_shared_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_shared(&lease_name, lock.path())?;
        Ok((lock, process_lease))
    }

    fn try_acquire_exclusive_worktree_write_lock(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<(KernelStateLock, ManagedProcessLease)> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok((lock, process_lease))
    }

    fn try_acquire_worktree_removal_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedWorktreeRemovalLease> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        self.try_acquire_worktree_removal_lease_for_incarnation(name, &incarnation)
    }

    fn try_acquire_worktree_removal_lease_for_incarnation(
        &self,
        name: &str,
        incarnation: &ManagedIncarnation,
    ) -> Result<ManagedWorktreeRemovalLease> {
        let lease_name = managed_worktree_lease_name(name, incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok(ManagedWorktreeRemovalLease {
            name: name.to_string(),
            incarnation_generation: incarnation.generation,
            incarnation_nonce: incarnation.nonce.clone(),
            _lock: lock,
            _process_lease: process_lease,
        })
    }

    #[cfg(test)]
    fn try_acquire_worktree_create_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedWorktreeCreateLease> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        self.try_acquire_worktree_create_lease_for_incarnation(name, &incarnation)
    }

    fn try_acquire_worktree_create_lease_for_incarnation(
        &self,
        name: &str,
        incarnation: &ManagedIncarnation,
    ) -> Result<ManagedWorktreeCreateLease> {
        let lease_name = managed_worktree_lease_name(name, incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok(ManagedWorktreeCreateLease {
            name: name.to_string(),
            incarnation_generation: incarnation.generation,
            incarnation_nonce: incarnation.nonce.clone(),
            _lock: lock,
            _process_lease: process_lease,
        })
    }

    /// `Busy` means checkout still owns the create lease. `Admitted(None)` means
    /// no lease file exists. `Admitted(Some)` holds a free lease file until
    /// recovery of this operation finishes.
    fn admit_create_recovery(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<CreateRecoveryAdmission> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        self.admit_create_recovery_for_incarnation(name, &incarnation)
    }

    fn admit_create_recovery_for_incarnation(
        &self,
        name: &str,
        incarnation: &ManagedIncarnation,
    ) -> Result<CreateRecoveryAdmission> {
        let lease_name = managed_worktree_lease_name(name, incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(CreateRecoveryAdmission::Busy);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Busy => Ok(CreateRecoveryAdmission::Busy),
            ExistingExclusiveLock::Missing => Ok(CreateRecoveryAdmission::Admitted(None)),
            ExistingExclusiveLock::Acquired(kernel_lock) => {
                let process_lease =
                    match ManagedProcessLease::acquire_exclusive(&lease_name, kernel_lock.path()) {
                        Ok(process_lease) => process_lease,
                        Err(error) => {
                            drop(kernel_lock);
                            if ManagedProcessLease::is_active(&lease_name) {
                                return Ok(CreateRecoveryAdmission::Busy);
                            }
                            return Err(error);
                        }
                    };
                Ok(CreateRecoveryAdmission::Admitted(Some(Box::new(
                    ManagedWorktreeCreateLease {
                        name: name.to_string(),
                        incarnation_generation: incarnation.generation,
                        incarnation_nonce: incarnation.nonce.clone(),
                        _lock: kernel_lock,
                        _process_lease: process_lease,
                    },
                ))))
            }
        }
    }

    /// `Busy` means an active remover still holds the exclusive per-incarnation
    /// removal lease while deleting already-quarantined directories off-lock.
    /// `Admitted` acquires the exclusive removal lease for crash recovery.
    fn admit_remove_recovery(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<RemoveRecoveryAdmission> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(RemoveRecoveryAdmission::Busy);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Busy => Ok(RemoveRecoveryAdmission::Busy),
            ExistingExclusiveLock::Missing => {
                let lease = self
                    .try_acquire_worktree_removal_lease_for_incarnation(name, &incarnation)
                    .with_context(|| {
                        format!(
                            "managed worktree '{name}' has an active cooperative execution lease; pending removal remains durable"
                        )
                    })?;
                Ok(RemoveRecoveryAdmission::Admitted(Box::new(lease)))
            }
            ExistingExclusiveLock::Acquired(kernel_lock) => {
                let process_lease =
                    match ManagedProcessLease::acquire_exclusive(&lease_name, kernel_lock.path()) {
                        Ok(process_lease) => process_lease,
                        Err(error) => {
                            drop(kernel_lock);
                            if ManagedProcessLease::is_active(&lease_name) {
                                return Ok(RemoveRecoveryAdmission::Busy);
                            }
                            return Err(error);
                        }
                    };
                Ok(RemoveRecoveryAdmission::Admitted(Box::new(
                    ManagedWorktreeRemovalLease {
                        name: name.to_string(),
                        incarnation_generation: incarnation.generation,
                        incarnation_nonce: incarnation.nonce,
                        _lock: kernel_lock,
                        _process_lease: process_lease,
                    },
                )))
            }
        }
    }

    fn worktree_has_active_execution_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<bool> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(true);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Missing => Ok(false),
            ExistingExclusiveLock::Busy => Ok(true),
            ExistingExclusiveLock::Acquired(_lock) => Ok(false),
        }
    }

    fn load(&self, lock: &ManagedWorktreeRegistryLock) -> Result<ManagedWorktreeRegistry> {
        Ok(self.load_with_incarnations(lock)?.0)
    }

    fn load_with_incarnations(
        &self,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<(ManagedWorktreeRegistry, BTreeMap<String, ManagedIncarnation>)> {
        if let Err(error) = self.verify_lock(lock) {
            lock.clear_verified_cache();
            lock.clear_shared_verified_tail();
            return Err(error);
        }
        let result = self.ensure_authenticated_state(lock).map(|store| {
            let tail = store.verified_tail();
            let value = &store.current().value;
            (value.registry.clone(), value.incarnations.clone(), tail)
        });
        let result = finish_with_registry_lock_verification(result, self.verify_lock(lock));
        match result {
            Ok((registry, incarnations, tail)) => {
                lock.set_verified_cache_with_tail(&registry, &incarnations, Some(tail.clone()));
                lock.set_shared_verified_tail(tail);
                Ok((registry, incarnations))
            }
            Err(error) => {
                lock.clear_verified_cache();
                lock.clear_shared_verified_tail();
                Err(error)
            }
        }
    }

    fn save(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        registry: &mut ManagedWorktreeRegistry,
    ) -> Result<()> {
        let _ = self.save_returning_incarnations(lock, registry)?;
        Ok(())
    }

    fn save_returning_incarnations(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        registry: &mut ManagedWorktreeRegistry,
    ) -> Result<BTreeMap<String, ManagedIncarnation>> {
        let verified_tail = lock
            .take_verified_tail_and_clear_cache()
            .or_else(|| lock.shared_verified_tail());
        lock.clear_shared_verified_tail();
        self.verify_lock(lock)?;
        run_managed_registry_after_precheck_hook();
        let result = (|| -> Result<(
            ManagedWorktreeRegistry,
            BTreeMap<String, ManagedIncarnation>,
            VerifiedSnapshotTail<AuthenticatedManagedState>,
        )> {
            self.verify_lock(lock)?;
            normalize_managed_registry(registry, &self.repository)?;
            let mut store = self.ensure_authenticated_state_for_save(lock, verified_tail.as_ref())?;
            let mut incarnations = store.current().value.incarnations.clone();
            let mut retired_leases = store.current().value.retired_leases.clone();
            // Scavenge any already-released retired leases in the same commit
            // instead of issuing a second standalone commit+fsync cycle.
            let _ = self.scavenge_retired_leases_in_place(&incarnations, &mut retired_leases)?;
            let retired_incarnations = reconcile_managed_incarnations(&mut incarnations, registry)?;
            self.queue_retired_leases(&retired_incarnations, &incarnations, &mut retired_leases)?;
            let revision = store
                .current()
                .value
                .snapshot_revision
                .checked_add(1)
                .context("authenticated managed registry revision exhausted")?;
            let value = AuthenticatedManagedState {
                version: 1,
                snapshot_revision: revision,
                repository: store.current().value.repository.clone(),
                registry: registry.clone(),
                incarnations,
                retired_leases,
            };
            self.verify_lock(lock)?;
            if revision % MANAGED_SNAPSHOT_MAX_RECORDS == 0 {
                let authenticator = self.open_authenticator()?;
                store = store.rollover(authenticator, revision, value)?;
            } else {
                store.commit(revision, value)?;
            }
            if !retired_incarnations.is_empty() {
                store = self.scavenge_retired_leases(store, lock)?;
            }
            self.validate_authenticated_state(&store)?;
            self.finalize_legacy_retirement(&store, lock)?;
            self.verify_lock(lock)?;
            let tail = store.verified_tail();
            let current = &store.current().value;
            Ok((current.registry.clone(), current.incarnations.clone(), tail))
        })();
        let result = finish_with_registry_lock_verification(result, self.verify_lock(lock));
        match result {
            Ok((saved_registry, incarnations, tail)) => {
                lock.set_verified_cache_with_tail(&saved_registry, &incarnations, Some(tail.clone()));
                lock.set_shared_verified_tail(tail);
                Ok(incarnations)
            }
            Err(error) => {
                lock.clear_verified_cache();
                lock.clear_shared_verified_tail();
                Err(error)
            }
        }
    }

    fn verify_lock(&self, lock: &ManagedWorktreeRegistryLock) -> Result<()> {
        if let Some(context) = &self.context {
            context.revalidate()?;
        }
        if lock.root_identity != *self.state_root.identity() {
            bail!("managed worktree registry lock belongs to a different state root");
        }
        lock.lock.verify(&self.state_root)
    }

    fn empty_registry(&self) -> ManagedWorktreeRegistry {
        ManagedWorktreeRegistry {
            version: MANAGED_WORKTREE_REGISTRY_VERSION,
            checksum: String::new(),
            repository: self.repository.clone(),
            records: BTreeMap::new(),
            operations: BTreeMap::new(),
            target_quarantines: BTreeMap::new(),
        }
    }

    fn ensure_authenticated_state(
        &self,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        if let Some(tail) = lock.shared_verified_tail() {
            if self
                .state_root
                .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
            {
                let authenticator = self.open_authenticator()?;
                if let Some(store) = AuthenticatedSnapshotStore::<
                    ManagedSnapshotSpec,
                    AuthenticatedManagedState,
                >::try_open_verified_tail(
                    authenticator, MANAGED_LOGICAL_ID, &tail
                )? {
                    let store = self.scavenge_retired_leases(store, lock)?;
                    self.validate_authenticated_state(&store)?;
                    self.finalize_legacy_retirement(&store, lock)?;
                    self.verify_lock(lock)?;
                    return Ok(store);
                }
            }
            lock.clear_shared_verified_tail();
        }
        self.ensure_authenticated_state_inner(lock, true)
    }

    fn ensure_authenticated_state_for_save(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        verified_tail: Option<&VerifiedSnapshotTail<AuthenticatedManagedState>>,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        if let Some(tail) = verified_tail {
            if self
                .state_root
                .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
            {
                let authenticator = self.open_authenticator()?;
                if let Some(store) = AuthenticatedSnapshotStore::<
                    ManagedSnapshotSpec,
                    AuthenticatedManagedState,
                >::try_open_verified_tail(
                    authenticator, MANAGED_LOGICAL_ID, tail
                )? {
                    self.validate_authenticated_state(&store)?;
                    self.verify_lock(lock)?;
                    return Ok(store);
                }
            }
            lock.clear_shared_verified_tail();
        }
        self.ensure_authenticated_state_inner(lock, false)
    }

    fn ensure_authenticated_state_inner(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        scavenge_and_finalize: bool,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        if self
            .state_root
            .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
        {
            let authenticator = self.open_authenticator()?;
            if let Some(store) = AuthenticatedSnapshotStore::<
                ManagedSnapshotSpec,
                AuthenticatedManagedState,
            >::try_open_initialized(
                authenticator, MANAGED_LOGICAL_ID
            )? {
                let store = if scavenge_and_finalize {
                    self.scavenge_retired_leases(store, lock)?
                } else {
                    store
                };
                self.validate_authenticated_state(&store)?;
                if scavenge_and_finalize {
                    self.finalize_legacy_retirement(&store, lock)?;
                }
                self.verify_lock(lock)?;
                return Ok(store);
            }
        }
        let preparation = prepare_legacy_retirement::<ManagedSnapshotSpec>(
            &self.repo_path,
            "managed_worktrees",
            "managed_worktrees.json",
            LEGACY_RETIREMENT_DOMAIN,
            &|| self.verify_lock(lock),
        )?;
        let (adoption, writer) = preparation.into_parts();
        let mut registry = match adoption {
            LegacyAdoption::Missing => self.empty_registry(),
            LegacyAdoption::Present(bytes) => {
                let registry: ManagedWorktreeRegistry = serde_json::from_slice(&bytes)
                    .context("signed legacy managed worktree registry is malformed")?;
                if registry.version != MANAGED_WORKTREE_REGISTRY_VERSION
                    || registry.repository != self.repository
                    || registry.checksum != managed_registry_checksum(&registry)?
                {
                    bail!("signed legacy managed registry failed repository/checksum validation");
                }
                if !registry.operations.is_empty() {
                    bail!("legacy managed registry contains in-flight operations; complete or recover them with the old binary before authenticated adoption");
                }
                registry
            }
        };
        normalize_managed_registry(&mut registry, &self.repository)?;
        let mut incarnations = BTreeMap::new();
        let retired = reconcile_managed_incarnations(&mut incarnations, &registry)?;
        if !retired.is_empty() {
            bail!("new authenticated managed state unexpectedly retired an incarnation");
        }
        let initial = AuthenticatedManagedState {
            version: 1,
            snapshot_revision: 1,
            repository: writer.authenticator().binding().clone(),
            registry,
            incarnations,
            retired_leases: BTreeMap::new(),
        };
        let store = AuthenticatedSnapshotStore::create(
            writer.into_authenticator()?,
            MANAGED_LOGICAL_ID,
            1,
            initial,
        )?;
        self.validate_authenticated_state(&store)?;
        self.finalize_legacy_retirement(&store, lock)?;
        self.verify_lock(lock)?;
        Ok(store)
    }

    fn open_authenticated_state(
        &self,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        let result = (|| -> Result<
            AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
        > {
            self.verify_lock(lock)?;
            let authenticator = self.open_authenticator()?;
            let store =
                AuthenticatedSnapshotStore::open_instance(authenticator, MANAGED_LOGICAL_ID)?;
            let store = self.scavenge_retired_leases(store, lock)?;
            self.validate_authenticated_state(&store)?;
            self.finalize_legacy_retirement(&store, lock)?;
            self.verify_lock(lock)?;
            Ok(store)
        })();
        match result {
            Ok(store) => {
                let tail = store.verified_tail();
                let current = &store.current().value;
                lock.set_verified_cache_with_tail(
                    &current.registry,
                    &current.incarnations,
                    Some(tail.clone()),
                );
                lock.set_shared_verified_tail(tail);
                Ok(store)
            }
            Err(error) => {
                lock.clear_verified_cache();
                lock.clear_shared_verified_tail();
                Err(error)
            }
        }
    }

    fn validate_authenticated_state(
        &self,
        store: &AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
    ) -> Result<()> {
        let snapshot = store.current();
        self.validate_authenticated_snapshot(snapshot, &store.identity().repository)
    }

    fn validate_authenticated_snapshot(
        &self,
        snapshot: &AuthenticatedSnapshot<AuthenticatedManagedState>,
        repository_binding: &RepositoryAuthBinding,
    ) -> Result<()> {
        if snapshot.value.version != 1
            || snapshot.value.snapshot_revision != snapshot.generation
            || snapshot.value.snapshot_revision != snapshot.token
            || snapshot.value.repository != *repository_binding
        {
            bail!("authenticated managed registry binding or revision is inconsistent");
        }
        if snapshot.value.registry.repository != self.repository
            || snapshot.value.registry.version != MANAGED_WORKTREE_REGISTRY_VERSION
            || snapshot.value.registry.checksum
                != managed_registry_checksum(&snapshot.value.registry)?
        {
            bail!("authenticated managed registry repository/checksum binding is inconsistent");
        }
        validate_registry_bounds(&snapshot.value.registry)?;
        validate_managed_incarnations(&snapshot.value.incarnations, &snapshot.value.registry)?;
        validate_retired_managed_leases(
            &snapshot.value.retired_leases,
            &snapshot.value.incarnations,
        )
    }

    fn finalize_legacy_retirement(
        &self,
        store: &AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<()> {
        finalize_legacy_retirement_with_authenticator::<ManagedSnapshotSpec>(
            store.authenticator(),
            "managed_worktrees",
            "managed_worktrees.json",
            LEGACY_RETIREMENT_DOMAIN,
            store.identity(),
            store.current().generation,
            &|| self.verify_lock(lock),
        )
    }

    fn active_incarnation(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedIncarnation> {
        self.verify_lock(lock)?;
        if let Some(found) = lock.cached_active_incarnation(name) {
            return found.with_context(|| {
                format!("managed worktree '{name}' has no active signed incarnation")
            });
        }
        let store = self.open_authenticated_state(lock)?;
        let incarnation = store
            .current()
            .value
            .incarnations
            .get(name)
            .filter(|incarnation| incarnation.active)
            .cloned()
            .with_context(|| {
                format!("managed worktree '{name}' has no active signed incarnation")
            })?;
        Ok(incarnation)
    }

    fn verify_authenticated_registry(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        registry: &ManagedWorktreeRegistry,
    ) -> Result<()> {
        self.verify_lock(lock)?;
        if let Some(matches) = lock.cached_registry_matches(registry) {
            if !matches {
                bail!("managed worktree registry changed since its authenticated destructive precheck");
            }
            return Ok(());
        }
        let store = self.open_authenticated_state(lock)?;
        if &store.current().value.registry != registry {
            bail!("managed worktree registry changed since its authenticated destructive precheck");
        }
        self.verify_lock(lock)
    }

    fn verify_removal_lease_current(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        lease: &ManagedWorktreeRemovalLease,
    ) -> Result<()> {
        let incarnation = self.active_incarnation(lock, &lease.name)?;
        if incarnation.generation != lease.incarnation_generation
            || incarnation.nonce != lease.incarnation_nonce
        {
            bail!("managed worktree removal lease belongs to a stale incarnation");
        }
        Ok(())
    }

    fn queue_retired_leases(
        &self,
        retired: &[(String, ManagedIncarnation)],
        active: &BTreeMap<String, ManagedIncarnation>,
        queue: &mut BTreeMap<String, FileIdentity>,
    ) -> Result<()> {
        for (name, incarnation) in retired {
            let lease_name = managed_worktree_lease_name(name, incarnation)?;
            let lease_name = lease_name
                .into_string()
                .map_err(|_| anyhow::anyhow!("managed worktree lease name is not UTF-8"))?;
            if active.iter().any(|(active_name, active_incarnation)| {
                managed_worktree_lease_name(active_name, active_incarnation)
                    .ok()
                    .is_some_and(|candidate| candidate == OsStr::new(&lease_name))
            }) {
                bail!("retired managed lease collides with an active incarnation");
            }
            let path = self.state_root.direct_child(&lease_name)?;
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    let identity = identity_for_path(&path)?;
                    if queue.insert(lease_name, identity).is_some() {
                        bail!("managed worktree retired lease was queued twice");
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("failed to inspect retired lease file"),
            }
        }
        validate_retired_managed_leases(queue, active)
    }

    fn scavenge_retired_leases_in_place(
        &self,
        active: &BTreeMap<String, ManagedIncarnation>,
        queue: &mut BTreeMap<String, FileIdentity>,
    ) -> Result<bool> {
        validate_retired_managed_leases(queue, active)?;
        let mut cleaned = false;
        for (name, expected_identity) in queue.clone() {
            let acquired =
                KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &name)
                    .context("failed to inspect retired managed lease")?;
            match acquired {
                ExistingExclusiveLock::Busy => continue,
                ExistingExclusiveLock::Missing => {
                    queue.remove(&name);
                    cleaned = true;
                }
                ExistingExclusiveLock::Acquired(lease) => {
                    if lease.identity() != &expected_identity {
                        bail!("retired managed lease path has a foreign or rebound identity");
                    }
                    lease.unlink_exact_direct(&self.state_root)?;
                    queue.remove(&name);
                    cleaned = true;
                }
            }
        }
        Ok(cleaned)
    }

    fn scavenge_retired_leases(
        &self,
        mut store: AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        let active = store.current().value.incarnations.clone();
        let mut queue = store.current().value.retired_leases.clone();
        let cleaned = self.scavenge_retired_leases_in_place(&active, &mut queue)?;
        if !cleaned {
            return Ok(store);
        }
        let revision = store
            .current()
            .value
            .snapshot_revision
            .checked_add(1)
            .context("authenticated managed registry revision exhausted")?;
        let mut value = store.current().value.clone();
        value.snapshot_revision = revision;
        value.retired_leases = queue;
        self.verify_lock(lock)?;
        lock.clear_shared_verified_tail();
        if revision % MANAGED_SNAPSHOT_MAX_RECORDS == 0 {
            let authenticator = self.open_authenticator()?;
            store = store.rollover(authenticator, revision, value)?;
        } else {
            store.commit(revision, value)?;
        }
        self.verify_lock(lock)?;
        Ok(store)
    }
}

fn finish_with_registry_lock_verification<T>(
    result: Result<T>,
    verification: Result<()>,
) -> Result<T> {
    match (result, verification) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(lock_error)) => Err(lock_error),
        (Err(error), Err(lock_error)) => Err(error.context(format!(
            "operation also lost its managed registry lock-path binding: {lock_error:#}"
        ))),
    }
}

#[cfg(test)]
thread_local! {
    static MANAGED_REGISTRY_AFTER_PRECHECK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, unix))]
fn set_managed_registry_after_precheck_hook(hook: impl FnOnce() + 'static) {
    MANAGED_REGISTRY_AFTER_PRECHECK_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_managed_registry_after_precheck_hook() {
    let hook = MANAGED_REGISTRY_AFTER_PRECHECK_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_managed_registry_after_precheck_hook() {}

#[cfg(test)]
thread_local! {
    static CREATE_CHECKOUT_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, unix))]
pub(crate) fn set_create_checkout_gap_hook(hook: impl FnOnce() + 'static) {
    CREATE_CHECKOUT_GAP_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
thread_local! {
    static REMOVE_OFF_LOCK_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, unix))]
fn set_remove_off_lock_gap_hook(hook: impl FnOnce() + 'static) {
    REMOVE_OFF_LOCK_GAP_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_remove_off_lock_gap_hook() {
    let hook = REMOVE_OFF_LOCK_GAP_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_remove_off_lock_gap_hook() {}

#[cfg(test)]
thread_local! {
    static REMOVE_PRE_QUARANTINE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, target_os = "linux"))]
fn set_remove_pre_quarantine_hook(hook: impl FnOnce() + 'static) {
    REMOVE_PRE_QUARANTINE_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_remove_pre_quarantine_hook() {
    let hook = REMOVE_PRE_QUARANTINE_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_remove_pre_quarantine_hook() {}

fn remove_phase_supports_off_lock_deletion(phase: ManagedWorktreeOperationPhase) -> bool {
    matches!(
        phase,
        ManagedWorktreeOperationPhase::MetadataQuarantined
            | ManagedWorktreeOperationPhase::WorktreeDeleted
            | ManagedWorktreeOperationPhase::MetadataDeleted
            | ManagedWorktreeOperationPhase::BranchDeleted
    )
}

#[cfg(test)]
fn run_create_checkout_gap_hook() {
    let hook = CREATE_CHECKOUT_GAP_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_create_checkout_gap_hook() {}

#[cfg(test)]
struct CreateCheckoutGapHookGuard;

#[cfg(test)]
impl Drop for CreateCheckoutGapHookGuard {
    fn drop(&mut self) {
        CREATE_CHECKOUT_GAP_HOOK.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

/// Registry lock plus the snapshot loaded under it.
#[must_use = "the registry lock must be held for the following authenticated save"]
struct LockedCreateRegistry {
    lock: ManagedWorktreeRegistryLock,
    registry: ManagedWorktreeRegistry,
}

/// Durable create subject checked around an off-lock cleanliness scan.
///
/// Only this subject is compared. Unrelated registry entries are left in place.
enum CreateCheckpoint {
    Operation {
        expected_operation: Box<ManagedWorktreeOperation>,
        expected_record: Option<ManagedWorktreeBinding>,
    },
    /// `creation_lock_pending` record and no operation for that agent.
    PendingLock {
        expected_binding: ManagedWorktreeBinding,
    },
}

enum CreateRegistryContext<'a> {
    Borrowed {
        lock: &'a ManagedWorktreeRegistryLock,
        registry: &'a mut ManagedWorktreeRegistry,
    },
    Owned {
        state: Option<Box<LockedCreateRegistry>>,
        owner: &'a ManagedWorktreeCreateLease,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateCleanlinessGapPhase {
    Operation(ManagedWorktreeOperationPhase),
    PendingCreationLock,
}

#[cfg(test)]
type CreateCleanlinessGapHook = (CreateCleanlinessGapPhase, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    static CREATE_CLEANLINESS_GAP_HOOK: std::cell::RefCell<Option<CreateCleanlinessGapHook>> =
        const { std::cell::RefCell::new(None) };
    static CREATE_CLEANLINESS_GAP_IN_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
fn set_create_cleanliness_gap_hook(
    phase: CreateCleanlinessGapPhase,
    hook: impl FnOnce() + 'static,
) {
    CREATE_CLEANLINESS_GAP_HOOK.with(|slot| *slot.borrow_mut() = Some((phase, Box::new(hook))));
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn set_create_staged_gap_hook(hook: impl FnOnce() + 'static) {
    set_create_cleanliness_gap_hook(
        CreateCleanlinessGapPhase::Operation(ManagedWorktreeOperationPhase::CreateStaged),
        hook,
    );
}

#[cfg(test)]
struct CreateCleanlinessGapHookGuard;

#[cfg(test)]
impl Drop for CreateCleanlinessGapHookGuard {
    fn drop(&mut self) {
        CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.set(false));
    }
}

fn fire_create_cleanliness_gap_hook(phase: CreateCleanlinessGapPhase) {
    #[cfg(test)]
    {
        if CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.get()) {
            return;
        }
        let hook = CREATE_CLEANLINESS_GAP_HOOK.with(|slot| {
            let matched = slot
                .borrow()
                .as_ref()
                .is_some_and(|(hook_phase, _)| *hook_phase == phase);
            if matched {
                slot.borrow_mut().take().map(|(_, hook)| hook)
            } else {
                None
            }
        });
        if let Some(hook) = hook {
            CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.set(true));
            let _guard = CreateCleanlinessGapHookGuard;
            hook();
        }
    }
    #[cfg(not(test))]
    {
        let _ = phase;
    }
}

fn create_checkpoint_name(checkpoint: &CreateCheckpoint) -> &str {
    match checkpoint {
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => expected_operation.name.as_str(),
        CreateCheckpoint::PendingLock { expected_binding } => expected_binding.name.as_str(),
    }
}

struct CreateLeaseIdentity {
    name: String,
    generation: u64,
    nonce: String,
}

struct CreateCleanWitness {
    path_identity: FileIdentity,
    metadata: StagedWorktreeMetadata,
}

struct CreateCleanScan {
    phase: CreateCleanlinessGapPhase,
    checkpoint: CreateCheckpoint,
    path: PathBuf,
    branch: String,
    oid: Oid,
}

impl<'a> CreateRegistryContext<'a> {
    fn is_owned(&self) -> bool {
        matches!(self, Self::Owned { .. })
    }

    fn lease_identity(&self) -> Option<CreateLeaseIdentity> {
        match self {
            Self::Owned { owner, .. } => Some(CreateLeaseIdentity {
                name: owner.name.clone(),
                generation: owner.incarnation_generation,
                nonce: owner.incarnation_nonce.clone(),
            }),
            Self::Borrowed { .. } => None,
        }
    }

    fn lock_ref(&self) -> Result<&BoundStateLock> {
        match self {
            Self::Borrowed { lock, .. } => Ok(&lock.lock),
            Self::Owned { state, .. } => Ok(&state
                .as_ref()
                .context("owned create registry lock is empty")?
                .lock
                .lock),
        }
    }

    fn registry_mut(&mut self) -> Result<&mut ManagedWorktreeRegistry> {
        match self {
            Self::Borrowed { registry, .. } => Ok(*registry),
            Self::Owned { state, .. } => Ok(&mut state
                .as_mut()
                .context("owned create registry lock is empty")?
                .registry),
        }
    }

    fn verify_registry(&self, store: &ManagedWorktreeRegistryStore) -> Result<()> {
        match self {
            Self::Borrowed { lock, registry } => {
                store.verify_authenticated_registry(lock, registry)
            }
            Self::Owned { state, .. } => {
                let state = state
                    .as_ref()
                    .context("owned create registry lock is empty")?;
                store.verify_authenticated_registry(&state.lock, &state.registry)
            }
        }
    }

    fn save_registry(&mut self, store: &ManagedWorktreeRegistryStore) -> Result<()> {
        match self {
            Self::Borrowed { lock, registry } => store.save(lock, registry),
            Self::Owned { state, .. } => {
                let state = state
                    .as_mut()
                    .context("owned create registry lock is empty")?;
                store.save(&state.lock, &mut state.registry)
            }
        }
    }

    fn with_locked_registry<T>(
        &self,
        body: impl FnOnce(&ManagedWorktreeRegistryLock, &ManagedWorktreeRegistry) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Borrowed { lock, registry } => body(lock, registry),
            Self::Owned { state, .. } => {
                let state = state
                    .as_ref()
                    .context("owned create registry lock is empty")?;
                body(&state.lock, &state.registry)
            }
        }
    }

    fn scan_create_cleanliness<'repo>(
        &mut self,
        repo: &'repo Repository,
        store: &ManagedWorktreeRegistryStore,
        scan: CreateCleanScan,
        cleanliness: CreationCleanliness<'_>,
        branch_guard: Option<Transaction<'repo>>,
    ) -> Result<Option<Transaction<'repo>>> {
        require_scan_branch_target(&scan)?;
        self.verify_registry(store)?;
        let Some(lease) = self.lease_identity() else {
            verify_worktree_clean_at(&scan.path, &scan.branch, scan.oid, cleanliness, None)?;
            return Ok(branch_guard);
        };
        self.with_locked_registry(|lock, registry| {
            authenticate_create_checkpoint(registry, &scan.checkpoint)?;
            authenticate_create_lease(
                store,
                lock,
                &lease,
                create_checkpoint_name(&scan.checkpoint),
            )
        })?;
        let witness = capture_create_clean_witness(
            &store.repository,
            create_checkpoint_name(&scan.checkpoint),
            &scan.branch,
            &scan.path,
        )?;
        require_scan_path_identity(&scan.checkpoint, &scan.path, &witness.path_identity)?;
        let LockedCreateRegistry {
            lock,
            registry: stale_registry,
        } = match self {
            Self::Owned { state, .. } => *state
                .take()
                .context("owned create registry lock is empty")?,
            Self::Borrowed { .. } => {
                bail!("borrowed create recovery cannot drop its registry lock")
            }
        };
        drop(stale_registry);
        drop(lock);
        fire_create_cleanliness_gap_hook(scan.phase);
        verify_worktree_clean_at(&scan.path, &scan.branch, scan.oid, cleanliness, None)?;
        drop(branch_guard);
        let lock = store.lock()?;
        let registry = store.load(&lock)?;
        let branch_guard = Some(lock_branch_reference(repo, &scan.branch)?);
        let subject = create_checkpoint_name(&scan.checkpoint).to_string();
        authenticate_create_checkpoint(&registry, &scan.checkpoint)?;
        authenticate_create_lease(store, &lock, &lease, &subject)?;
        let current =
            capture_create_clean_witness(&store.repository, &subject, &scan.branch, &scan.path)?;
        if current.path_identity != witness.path_identity || current.metadata != witness.metadata {
            bail!("worktree '{subject}' changed during off-lock cleanliness");
        }
        require_scan_path_identity(&scan.checkpoint, &scan.path, &current.path_identity)?;
        verify_local_branch_oid(repo, &scan.branch, scan.oid)?;
        match &scan.checkpoint {
            CreateCheckpoint::Operation {
                expected_operation, ..
            } => {
                if verify_create_branch_exact(repo, expected_operation)? != scan.oid {
                    bail!(
                        "create operation '{}' branch ownership changed during off-lock cleanliness",
                        expected_operation.name
                    );
                }
                let root = SafeRoot::open_existing(&expected_operation.root)?;
                if root.identity() != &expected_operation.root_identity
                    || root.direct_child(&expected_operation.name)? != expected_operation.path
                {
                    bail!(
                        "create operation '{}' root/path binding changed during off-lock cleanliness",
                        expected_operation.name
                    );
                }
                if matches!(
                    expected_operation.phase,
                    ManagedWorktreeOperationPhase::CreateStaged
                        | ManagedWorktreeOperationPhase::CreateObserved
                ) {
                    ensure_creation_worktree_locked(repo, &expected_operation.name)?;
                }
                allow_recorded_gitdir_after_final_rename(
                    expected_operation,
                    &store.repository,
                    &scan.path,
                    &scan.branch,
                )?;
            }
            CreateCheckpoint::PendingLock { expected_binding } => {
                let verified = verify_managed_worktree_binding(
                    repo,
                    &store.repository,
                    expected_binding,
                    false,
                )?;
                if verified.path != scan.path || verified.branch_oid != scan.oid {
                    bail!(
                        "pending creation lock '{}' no longer matches its cleanliness target",
                        expected_binding.name
                    );
                }
            }
        }
        if let Self::Owned { state, .. } = self {
            *state = Some(Box::new(LockedCreateRegistry { lock, registry }));
        }
        Ok(branch_guard)
    }
}

fn authenticate_create_checkpoint(
    registry: &ManagedWorktreeRegistry,
    checkpoint: &CreateCheckpoint,
) -> Result<()> {
    match checkpoint {
        CreateCheckpoint::Operation {
            expected_operation,
            expected_record,
        } => {
            if registry.operations.get(&expected_operation.name)
                != Some(expected_operation.as_ref())
            {
                bail!(
                    "create operation '{}' changed around off-lock cleanliness",
                    expected_operation.name
                );
            }
            match expected_record {
                Some(expected) if expected.name == expected_operation.name => {
                    if registry.records.get(&expected_operation.name) != Some(expected) {
                        bail!(
                            "create record '{}' changed around off-lock cleanliness",
                            expected_operation.name
                        );
                    }
                }
                Some(_) => bail!(
                    "create record '{}' does not belong to its operation",
                    expected_operation.name
                ),
                None => {
                    if registry.records.contains_key(&expected_operation.name) {
                        bail!(
                            "create operation '{}' gained a record around off-lock cleanliness",
                            expected_operation.name
                        );
                    }
                }
            }
        }
        CreateCheckpoint::PendingLock { expected_binding } => {
            if !expected_binding.creation_lock_pending {
                bail!(
                    "pending creation lock for '{}' is not pending",
                    expected_binding.name
                );
            }
            if registry.operations.contains_key(&expected_binding.name) {
                bail!(
                    "pending creation lock '{}' has an operation",
                    expected_binding.name
                );
            }
            if registry.records.get(&expected_binding.name) != Some(expected_binding) {
                bail!(
                    "pending creation lock '{}' changed around off-lock cleanliness",
                    expected_binding.name
                );
            }
        }
    }
    Ok(())
}

fn authenticate_create_lease(
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    lease: &CreateLeaseIdentity,
    subject: &str,
) -> Result<()> {
    if lease.name != subject {
        bail!("create lease '{}' does not own '{subject}'", lease.name);
    }
    let incarnation = store.active_incarnation(lock, &lease.name)?;
    if !incarnation.active
        || incarnation.generation != lease.generation
        || incarnation.nonce != lease.nonce
    {
        bail!(
            "create lease for '{}' does not match the authenticated incarnation",
            lease.name
        );
    }
    Ok(())
}

fn capture_create_clean_witness(
    repository: &ManagedRepositoryBinding,
    name: &str,
    branch: &str,
    path: &Path,
) -> Result<CreateCleanWitness> {
    Ok(CreateCleanWitness {
        path_identity: identity_for_path(path)?,
        metadata: capture_staged_worktree_metadata(repository, name, branch, path)?,
    })
}

fn require_scan_branch_target(scan: &CreateCleanScan) -> Result<()> {
    match &scan.checkpoint {
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => {
            if scan.phase != CreateCleanlinessGapPhase::Operation(expected_operation.phase) {
                bail!(
                    "cleanliness phase is not create operation '{}' phase",
                    expected_operation.name
                );
            }
            if expected_operation.branch != scan.branch {
                bail!(
                    "cleanliness branch '{}' is not create operation '{}'",
                    scan.branch,
                    expected_operation.branch
                );
            }
            if expected_create_branch_oid(expected_operation)? != scan.oid {
                bail!(
                    "cleanliness OID {} is not the owned branch OID for '{}'",
                    scan.oid,
                    expected_operation.name
                );
            }
            let bound = expected_operation.path == scan.path
                || expected_operation.staging_path.as_deref() == Some(scan.path.as_path())
                || expected_operation
                    .binding
                    .as_ref()
                    .is_some_and(|binding| binding.path == scan.path);
            if !bound {
                bail!(
                    "cleanliness path {} is not bound to create operation '{}'",
                    scan.path.display(),
                    expected_operation.name
                );
            }
        }
        CreateCheckpoint::PendingLock { expected_binding } => {
            if scan.phase != CreateCleanlinessGapPhase::PendingCreationLock {
                bail!(
                    "cleanliness phase is not the pending creation lock for '{}'",
                    expected_binding.name
                );
            }
            if expected_binding.path != scan.path || expected_binding.branch != scan.branch {
                bail!(
                    "cleanliness target is not the pending worktree for '{}'",
                    expected_binding.name
                );
            }
            let created = Oid::from_str(&expected_binding.created_branch_oid)
                .context("pending creation-lock branch OID is malformed")?;
            if created != scan.oid {
                bail!(
                    "cleanliness OID {} is not the recorded branch OID for '{}'",
                    scan.oid,
                    expected_binding.name
                );
            }
        }
    }
    Ok(())
}

fn require_scan_path_identity(
    checkpoint: &CreateCheckpoint,
    path: &Path,
    identity: &FileIdentity,
) -> Result<()> {
    match checkpoint {
        CreateCheckpoint::PendingLock { expected_binding } => {
            if path != expected_binding.path || identity != &expected_binding.path_identity {
                bail!(
                    "pending worktree '{}' identity changed",
                    expected_binding.name
                );
            }
        }
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => {
            if path == expected_operation.path {
                let staged = expected_operation
                    .staged_path_identity
                    .as_ref()
                    .context("final create path has no staged worktree identity")?;
                if identity != staged {
                    bail!(
                        "final worktree '{}' is not the staged worktree identity",
                        expected_operation.name
                    );
                }
            } else if expected_operation.staging_path.as_deref() == Some(path) {
                if let Some(staged) = expected_operation.staged_path_identity.as_ref() {
                    if identity != staged {
                        bail!(
                            "staged worktree '{}' identity changed",
                            expected_operation.name
                        );
                    }
                }
            } else {
                bail!(
                    "cleanliness path {} is not bound to create operation '{}'",
                    path.display(),
                    expected_operation.name
                );
            }
        }
    }
    Ok(())
}

fn allow_recorded_gitdir_after_final_rename(
    operation: &ManagedWorktreeOperation,
    repository: &ManagedRepositoryBinding,
    path: &Path,
    branch: &str,
) -> Result<()> {
    let Some(recorded) = operation.staged_metadata.as_ref() else {
        return Ok(());
    };
    let on_final_path = path == operation.path.as_path();
    let staging_gone = match operation.staging_path.as_ref() {
        Some(staging) => !path_entry_exists(staging)?,
        None => true,
    };
    if verify_staged_worktree_metadata(
        recorded,
        repository,
        branch,
        path,
        operation.staging_path.as_deref(),
        operation.relative_paths && on_final_path && staging_gone,
    )? {
        return Ok(());
    }
    if on_final_path && staging_gone {
        verify_gitdir_backlinks(
            &path.join(".git"),
            &recorded.metadata_dir,
            &recorded.metadata_dir.join("gitdir"),
            path,
        )?;
        return Ok(());
    }
    bail!(
        "create operation '{}' staged gitdir changed outside the final-path rewrite",
        operation.name
    )
}

fn managed_worktree_lease_name(name: &str, incarnation: &ManagedIncarnation) -> Result<OsString> {
    let normalized = normalize_agent_id(name)?;
    if normalized != name {
        bail!("managed worktree lease name is not canonical");
    }
    validate_managed_incarnation(incarnation)?;
    Ok(OsString::from(format!(
        "managed-worktree-{name}-{}-{}.execution.lock",
        incarnation.generation, incarnation.nonce
    )))
}

#[cfg(test)]
pub(crate) fn managed_worktree_lease_name_for_test(
    name: &str,
    generation: u64,
    nonce: &str,
) -> Result<OsString> {
    managed_worktree_lease_name(
        name,
        &ManagedIncarnation {
            generation,
            nonce: nonce.to_string(),
            active: true,
        },
    )
}

fn normalize_managed_registry(
    registry: &mut ManagedWorktreeRegistry,
    repository: &ManagedRepositoryBinding,
) -> Result<()> {
    registry.version = MANAGED_WORKTREE_REGISTRY_VERSION;
    registry.repository = repository.clone();
    validate_registry_bounds(registry)?;
    registry.checksum = managed_registry_checksum(registry)?;
    let bytes = serde_json::to_vec(registry)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANAGED_REGISTRY_BYTES {
        bail!("managed worktree registry exceeds its serialized size limit");
    }
    Ok(())
}

fn reconcile_managed_incarnations(
    incarnations: &mut BTreeMap<String, ManagedIncarnation>,
    registry: &ManagedWorktreeRegistry,
) -> Result<Vec<(String, ManagedIncarnation)>> {
    let active = registry
        .records
        .keys()
        .chain(registry.operations.keys())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let retired_names = incarnations
        .keys()
        .filter(|name| !active.contains(*name))
        .cloned()
        .collect::<Vec<_>>();
    let mut retired = Vec::with_capacity(retired_names.len());
    for name in retired_names {
        let incarnation = incarnations
            .remove(&name)
            .context("managed worktree incarnation disappeared during pruning")?;
        retired.push((name, incarnation));
    }
    for name in active {
        match incarnations.get_mut(&name) {
            Some(incarnation) if incarnation.active => {}
            Some(_) => bail!("active managed incarnation is marked inactive"),
            None => {
                incarnations.insert(
                    name,
                    ManagedIncarnation {
                        generation: 1,
                        nonce: random_identifier()?,
                        active: true,
                    },
                );
            }
        }
    }
    validate_managed_incarnations(incarnations, registry)?;
    Ok(retired)
}

fn validate_managed_incarnation(incarnation: &ManagedIncarnation) -> Result<()> {
    if incarnation.generation == 0
        || incarnation.nonce.len() != 64
        || !incarnation
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("managed worktree incarnation is malformed");
    }
    Ok(())
}

fn validate_managed_incarnations(
    incarnations: &BTreeMap<String, ManagedIncarnation>,
    registry: &ManagedWorktreeRegistry,
) -> Result<()> {
    if incarnations.len() > MAX_MANAGED_RECORDS.saturating_add(MAX_MANAGED_OPERATIONS) {
        bail!("managed worktree incarnation registry exceeds its bound");
    }
    for (name, incarnation) in incarnations {
        if normalize_agent_id(name)? != *name {
            bail!("managed worktree incarnation key is not canonical");
        }
        validate_managed_incarnation(incarnation)?;
        let expected_active =
            registry.records.contains_key(name) || registry.operations.contains_key(name);
        if !incarnation.active || !expected_active {
            bail!("managed worktree incarnation activity does not match the signed registry");
        }
    }
    for name in registry.records.keys().chain(registry.operations.keys()) {
        if !incarnations
            .get(name)
            .is_some_and(|incarnation| incarnation.active)
        {
            bail!("signed managed registry entry has no active incarnation");
        }
    }
    Ok(())
}

fn validate_retired_managed_leases(
    leases: &BTreeMap<String, FileIdentity>,
    active: &BTreeMap<String, ManagedIncarnation>,
) -> Result<()> {
    if leases.len() > MAX_MANAGED_RECORDS.saturating_add(MAX_MANAGED_OPERATIONS) {
        bail!("retired managed lease cleanup queue exceeds its bound");
    }
    let active_names = active
        .iter()
        .map(|(name, incarnation)| managed_worktree_lease_name(name, incarnation))
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    for (name, identity) in leases {
        let parsed = parse_managed_worktree_lease_name(name)?;
        if active_names.contains(OsStr::new(name))
            || identity.device == 0
            || identity.file == 0
            || parsed.0.is_empty()
        {
            bail!("retired managed lease cleanup entry is malformed or active");
        }
    }
    Ok(())
}

fn parse_managed_worktree_lease_name(name: &str) -> Result<(String, ManagedIncarnation)> {
    let body = name
        .strip_prefix("managed-worktree-")
        .and_then(|value| value.strip_suffix(".execution.lock"))
        .context("retired managed lease name is not canonical")?;
    let (prefix, nonce) = body
        .rsplit_once('-')
        .context("retired managed lease nonce is missing")?;
    let (agent_id, generation) = prefix
        .rsplit_once('-')
        .context("retired managed lease generation is missing")?;
    let generation = generation
        .parse::<u64>()
        .context("retired managed lease generation is malformed")?;
    let incarnation = ManagedIncarnation {
        generation,
        nonce: nonce.to_string(),
        active: true,
    };
    if managed_worktree_lease_name(agent_id, &incarnation)?.to_str() != Some(name) {
        bail!("retired managed lease name is not canonical");
    }
    Ok((agent_id.to_string(), incarnation))
}

fn managed_registry_checksum(registry: &ManagedWorktreeRegistry) -> Result<String> {
    let payload = if registry.target_quarantines.is_empty() {
        serde_json::to_vec(&(
            registry.version,
            &registry.repository,
            &registry.records,
            &registry.operations,
        ))
    } else {
        serde_json::to_vec(&(
            registry.version,
            &registry.repository,
            &registry.records,
            &registry.operations,
            &registry.target_quarantines,
        ))
    }
    .context("failed to encode managed worktree registry checksum payload")?;
    Ok(stable_checksum(&payload))
}

enum QuarantinedTargetRemovalOutcome {
    Removed,
    Preserved { detail: String },
}

fn inspect_and_remove_quarantined_target(
    worktree_path: &Path,
    quarantine_path: &Path,
    expected_identity: &FileIdentity,
) -> Result<QuarantinedTargetRemovalOutcome> {
    if let Some(detail) = inspect_quarantined_worktree_nested_repositories(
        worktree_path,
        quarantine_path,
        expected_identity,
        false,
    )? {
        return Ok(QuarantinedTargetRemovalOutcome::Preserved { detail });
    }
    remove_quarantined_bound_directory(worktree_path, quarantine_path, expected_identity)?;
    Ok(QuarantinedTargetRemovalOutcome::Removed)
}

fn recover_pending_target_quarantines(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    candidate_agent_ids: Option<&BTreeSet<String>>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<()> {
    let keys: Vec<String> = registry.target_quarantines.keys().cloned().collect();
    if keys.is_empty() {
        return Ok(());
    }
    let repo_root = repo.workdir().unwrap_or_else(|| repo.path());
    let active_claims: BTreeSet<String> = SyncStore::query_snapshot(repo_root)?
        .into_iter()
        .map(|claim| claim.agent_id)
        .collect();
    for lane_name in keys {
        if candidate_agent_ids.is_some_and(|ids| !ids.contains(&lane_name)) {
            continue;
        }
        let Some(record) = registry.target_quarantines.get(&lane_name).cloned() else {
            continue;
        };
        // Reconcile stale target quarantine records if the owning worktree was
        // already removed or replaced by a different worktree identity.
        // Preserve the journal on indeterminate identity lookup errors.
        if !path_entry_exists(&record.worktree_path)? {
            registry.target_quarantines.remove(&lane_name);
            store.save(lock, registry)?;
            continue;
        }
        let expected_worktree_identity = record
            .worktree_identity
            .as_ref()
            .or_else(|| registry.records.get(&lane_name).map(|b| &b.path_identity));
        if let Some(expected_wt_id) = expected_worktree_identity {
            let observed_wt_id = identity_for_path(&record.worktree_path)?;
            if &observed_wt_id != expected_wt_id {
                registry.target_quarantines.remove(&lane_name);
                store.save(lock, registry)?;
                continue;
            }
        }
        let source_still_bound = path_entry_exists(&record.target_path)?
            && identity_for_path(&record.target_path)
                .ok()
                .as_ref()
                .is_some_and(|id| id == &record.target_identity);
        if source_still_bound {
            // Crashed before physical rename; clear the journal entry without deleting target/.
            registry.target_quarantines.remove(&lane_name);
            store.save(lock, registry)?;
            continue;
        }
        // Check active durable claims for the lane or its retry owner; defer if claimed.
        let retry_owner = lane_name.rsplit_once(".attempt-").map(|(owner, _)| owner);
        if active_claims.contains(&lane_name)
            || retry_owner.is_some_and(|owner| active_claims.contains(owner))
        {
            continue;
        }
        // Acquire a removal lease if the lane is still registered; defer if an execution lease is held.
        let _removal_lease = if registry.records.contains_key(&lane_name) {
            match store.try_acquire_worktree_removal_lease(lock, &lane_name) {
                Ok(lease) => Some(lease),
                Err(error) if is_active_lease_error(&error) => continue,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        // Check target liveness against every remaining actual payload
        // (direct quarantine, container-backed `<quarantine>/payload`, and
        // deterministic cleanup coordinate) before deletion.
        let mut target_live_or_unknown = false;
        let quarantine_name = record
            .quarantine_path
            .file_name()
            .context("target quarantine path lacks a final component")?;
        let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
            quarantine_name,
            &record.target_identity,
        )?;
        let lane_canonical_path = fs::canonicalize(&record.worktree_path).with_context(|| {
            format!(
                "failed to resolve managed worktree {}",
                record.worktree_path.display()
            )
        })?;
        let lane_identity = identity_for_path(&record.worktree_path)?;
        #[cfg(target_os = "linux")]
        {
            // Resolve payload coordinates, then DROP `SafeRoot` handles BEFORE
            // running `target_liveness` so `/proc` never observes our own open
            // inspection file descriptors as a live build.
            let mut resolved_payload_paths = Vec::new();
            {
                let root = SafeRoot::open_existing(&record.worktree_path)?;
                for candidate_name in [quarantine_name, cleanup_name.as_os_str()] {
                    if !root.direct_child_exists(candidate_name)? {
                        continue;
                    }
                    if let Some(payload_root) = crate::safe_state::quarantined_payload_root(
                        &root,
                        candidate_name,
                        &record.target_identity,
                    )? {
                        resolved_payload_paths.push(payload_root.path().to_path_buf());
                    }
                }
            }
            for payload_path in resolved_payload_paths {
                let canonical_path = fs::canonicalize(&payload_path).with_context(|| {
                    format!(
                        "failed to resolve quarantined target payload {}",
                        payload_path.display()
                    )
                })?;
                let liveness_target = WorktreeGcTarget {
                    path: payload_path,
                    canonical_path,
                    identity: record.target_identity.clone(),
                    lane_canonical_path: lane_canonical_path.clone(),
                    lane_identity: lane_identity.clone(),
                };
                match target_liveness(&liveness_target) {
                    WorktreeTargetLiveness::Clear => {}
                    WorktreeTargetLiveness::Live(_) | WorktreeTargetLiveness::Unknown(_) => {
                        target_live_or_unknown = true;
                        break;
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let cleanup_path = record.worktree_path.join(&cleanup_name);
            for candidate in [record.quarantine_path.as_path(), cleanup_path.as_path()] {
                if !path_entry_exists(candidate)? {
                    continue;
                }
                let canonical_path = fs::canonicalize(candidate).with_context(|| {
                    format!(
                        "failed to resolve quarantined target {}",
                        candidate.display()
                    )
                })?;
                let liveness_target = WorktreeGcTarget {
                    path: candidate.to_path_buf(),
                    canonical_path,
                    identity: record.target_identity.clone(),
                    lane_canonical_path: lane_canonical_path.clone(),
                    lane_identity: lane_identity.clone(),
                };
                match target_liveness(&liveness_target) {
                    WorktreeTargetLiveness::Unknown(_) => {
                        target_live_or_unknown = true;
                        break;
                    }
                }
            }
        }
        if target_live_or_unknown {
            continue;
        }
        match inspect_and_remove_quarantined_target(
            &record.worktree_path,
            &record.quarantine_path,
            &record.target_identity,
        )? {
            QuarantinedTargetRemovalOutcome::Removed => {
                registry.target_quarantines.remove(&lane_name);
                store.save(lock, registry)?;
            }
            QuarantinedTargetRemovalOutcome::Preserved { detail } => {
                tracing::warn!(
                    lane = %lane_name,
                    detail = %detail,
                    "deferring quarantined target cleanup because nested repository was discovered"
                );
            }
        }
    }
    Ok(())
}

fn validate_registry_bounds(registry: &ManagedWorktreeRegistry) -> Result<()> {
    if registry.records.len() > MAX_MANAGED_RECORDS {
        bail!(
            "managed worktree registry has {} records, exceeding its limit of {MAX_MANAGED_RECORDS}",
            registry.records.len()
        );
    }
    if registry.operations.len() > MAX_MANAGED_OPERATIONS {
        bail!(
            "managed worktree registry has {} operations, exceeding its limit of {MAX_MANAGED_OPERATIONS}",
            registry.operations.len()
        );
    }
    for (name, binding) in &registry.records {
        if normalize_agent_id(name)? != *name || binding.name != *name {
            bail!("managed worktree registry record key/name is not canonical");
        }
        validate_branch_name(&binding.branch)?;
    }
    for (name, operation) in &registry.operations {
        if normalize_agent_id(name)? != *name || operation.name != *name {
            bail!("managed worktree registry operation key/name is not canonical");
        }
        validate_branch_name(&operation.branch)?;
        if let Some(checksum) = operation.gc_dirtiness_checksum.as_deref() {
            if operation.kind != ManagedWorktreeOperationKind::Remove
                || checksum.len() > 128
                || !checksum.starts_with("maco-v1-")
                || !checksum.bytes().all(|byte| byte.is_ascii_graphic())
                || operation.removal_safety.is_some()
            {
                bail!("managed worktree operation has invalid legacy GC safety state");
            }
        }
        if let Some(safety) = operation.removal_safety.as_ref() {
            if operation.kind != ManagedWorktreeOperationKind::Remove {
                bail!("managed worktree create operation has removal safety state");
            }
            validate_managed_removal_safety(operation, safety)?;
        }
    }
    Ok(())
}

fn validate_managed_removal_safety(
    operation: &ManagedWorktreeOperation,
    safety: &ManagedRemovalSafety,
) -> Result<()> {
    match safety {
        ManagedRemovalSafety::Explicit => Ok(()),
        ManagedRemovalSafety::GarbageCollection { dirtiness, target } => {
            if !operation.force || operation.delete_branch {
                bail!("managed GC removal safety state has incompatible removal flags");
            }
            match dirtiness {
                ManagedGcDirtinessSnapshot::Clean => {}
                ManagedGcDirtinessSnapshot::UntrackedOnly { paths } => {
                    if paths.is_empty() || paths.len() > MAX_GC_ALLOWED_UNTRACKED_PATHS {
                        bail!("managed GC dirtiness snapshot path count is out of bounds");
                    }
                    let mut total_bytes = 0usize;
                    let mut previous = None;
                    for wire in paths {
                        let path = worktree_report_path_from_wire(wire)?;
                        if previous
                            .as_ref()
                            .is_some_and(|prior: &PathBuf| prior >= &path)
                        {
                            bail!("managed GC dirtiness snapshot paths are not canonical");
                        }
                        total_bytes = total_bytes
                            .checked_add(worktree_path_native_bytes(&path))
                            .context("managed GC dirtiness snapshot byte count overflowed")?;
                        if total_bytes > MAX_GC_ALLOWED_UNTRACKED_TOTAL_BYTES {
                            bail!("managed GC dirtiness snapshot exceeds its aggregate byte bound");
                        }
                        previous = Some(path);
                    }
                }
            }
            if let ManagedGcTargetSnapshot::Present { identity } = target {
                if identity.device == 0 || identity.file == 0 {
                    bail!("managed GC target snapshot has an invalid filesystem identity");
                }
            }
            Ok(())
        }
        ManagedRemovalSafety::RunRetirement {
            target,
            eligibility,
            claim_owner_agent_id,
            retiring_branch_ref_stamp,
            branch_delete_attempted: _,
        } => {
            if let Some(owner) = claim_owner_agent_id.as_deref() {
                normalize_agent_id(owner).context(
                    "managed run-retirement safety state has invalid claim_owner_agent_id",
                )?;
            }
            if let Some(stamp) = retiring_branch_ref_stamp {
                if stamp.identity.device == 0 || stamp.identity.file == 0 {
                    bail!(
                        "managed run-retirement branch ref stamp has invalid filesystem coordinates"
                    );
                }
            }
            if operation.kind != ManagedWorktreeOperationKind::Remove
                || !operation.force
                || !operation.delete_branch
            {
                bail!("managed run-retirement safety state has incompatible removal flags");
            }
            if operation.branch_ownership != ManagedBranchOwnership::CreatedByMars {
                bail!(
                    "managed run-retirement safety state requires CreatedByMars branch ownership"
                );
            }
            let binding = operation
                .binding
                .as_ref()
                .context("managed run-retirement operation lacks create-time binding")?;
            if !binding.branch_created_by_mars {
                bail!("managed run-retirement binding indicates branch was not created by MARS");
            }
            let expected_branch_oid = operation
                .expected_branch_oid
                .as_deref()
                .context("managed run-retirement operation lacks expected branch OID")?;
            Oid::from_str(expected_branch_oid)
                .context("managed run-retirement operation has malformed expected branch OID")?;
            let owned_branch_oid = operation
                .owned_branch_oid
                .as_deref()
                .context("managed run-retirement operation lacks owned branch OID")?;
            Oid::from_str(owned_branch_oid)
                .context("managed run-retirement operation has malformed owned branch OID")?;
            if let ManagedGcTargetSnapshot::Present { identity } = target {
                if identity.device == 0 || identity.file == 0 {
                    bail!(
                        "managed run-retirement target snapshot has an invalid filesystem identity"
                    );
                }
            }
            validate_run_retirement_eligibility_metadata(
                binding,
                expected_branch_oid,
                eligibility,
            )?;
            Ok(())
        }
    }
}

fn validate_run_retirement_integration_ref_format(
    integration_ref: &str,
    retiring_branch: &str,
) -> Result<String> {
    if !integration_ref.starts_with("refs/heads/")
        || integration_ref.trim() != integration_ref
        || integration_ref.contains("..")
    {
        bail!(
            "run retirement integration reference must be a canonical local branch ref such as refs/heads/main"
        );
    }
    let normalized =
        git2::Reference::normalize_name(integration_ref, git2::ReferenceFormat::ALLOW_ONELEVEL)
            .context("run retirement integration reference is invalid")?;
    if normalized != integration_ref {
        bail!("run retirement integration reference is not canonical");
    }
    let retiring_ref = format!("refs/heads/{retiring_branch}");
    if normalized == retiring_ref {
        bail!("run retirement integration reference cannot self-reference retiring branch '{retiring_branch}'");
    }
    Ok(normalized)
}

fn validate_run_retirement_eligibility_metadata(
    binding: &ManagedWorktreeBinding,
    expected_branch_oid: &str,
    eligibility: &RunRetirementBranchEligibility,
) -> Result<()> {
    match eligibility {
        RunRetirementBranchEligibility::ZeroCommit { base_oid } => {
            Oid::from_str(base_oid)
                .context("managed run-retirement zero-commit eligibility has malformed base OID")?;
            if base_oid != &binding.base_oid {
                bail!(
                    "managed run-retirement zero-commit base OID does not match binding base OID"
                );
            }
            if expected_branch_oid != base_oid {
                bail!(
                    "managed run-retirement zero-commit expected branch OID does not match base OID"
                );
            }
            Ok(())
        }
        RunRetirementBranchEligibility::MergedInto { integration_ref } => {
            validate_run_retirement_integration_ref_format(integration_ref, &binding.branch)?;
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn lock_run_retirement_claims(repo: &Repository) -> Result<LockedClaimsSnapshot> {
    let repo_path = repo.workdir().unwrap_or_else(|| repo.path());
    SyncStore::open(repo_path)?
        .lock_authenticated_snapshot()
        .context("failed to lock authenticated claims for run retirement")
}

#[cfg(test)]
#[allow(dead_code)]
fn try_lock_run_retirement_claims(repo: &Repository) -> Result<LockedClaimsSnapshot> {
    let repo_path = repo.workdir().unwrap_or_else(|| repo.path());
    SyncStore::open_existing_without_init(repo_path)?
        .try_lock_authenticated_snapshot()
        .context("failed to acquire non-blocking claims lock for run retirement recovery")
}

fn try_lock_gc_claims_or_absent_guard(repo: &Repository) -> Result<LockedClaimsSnapshot> {
    let repo_path = repo.workdir().unwrap_or_else(|| repo.path());
    SyncStore::open_existing_without_init(repo_path)?
        .try_lock_authenticated_snapshot_or_absent_guard()
        .context("failed to acquire non-blocking claims lock for GC recovery")
}

fn loose_local_branch_ref_path(repo: &Repository, branch: &str) -> PathBuf {
    let mut path = repo.commondir().join("refs").join("heads");
    for component in branch.split('/') {
        path.push(component);
    }
    path
}

fn loose_local_branch_reflog_path(repo: &Repository, branch: &str) -> PathBuf {
    let mut path = repo.commondir().join("logs").join("refs").join("heads");
    for component in branch.split('/') {
        path.push(component);
    }
    path
}

fn capture_loose_branch_ref_stamp(
    repo: &Repository,
    branch: &str,
) -> Result<Option<BranchRefStamp>> {
    validate_branch_name(branch)?;
    let path = loose_local_branch_ref_path(repo, branch);
    if !path_entry_exists(&path)? {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("failed to inspect loose branch ref {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "loose branch ref '{}' at {} is not a regular file",
            branch,
            path.display()
        );
    }
    let identity = identity_for_path(&path)?;
    #[cfg(unix)]
    let (mtime_secs, mtime_nanos, ctime_secs, ctime_nanos) = {
        use std::os::unix::fs::MetadataExt as _;
        (
            meta.mtime(),
            u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            meta.ctime(),
            u32::try_from(meta.ctime_nsec()).unwrap_or(0),
        )
    };
    #[cfg(not(unix))]
    let (mtime_secs, mtime_nanos, ctime_secs, ctime_nanos) = (0, 0, 0, 0);
    Ok(Some(BranchRefStamp {
        identity,
        mtime_secs,
        mtime_nanos,
        ctime_secs,
        ctime_nanos,
    }))
}

fn capture_branch_creation_reflog_entry_for_token(
    repo: &Repository,
    branch: &str,
    expected_oid: Oid,
    unique_token: &str,
) -> Result<Option<String>> {
    let Some(lines) = read_branch_reflog_lines_bounded(repo, branch)? else {
        return Ok(None);
    };
    let Some(last) = lines.last() else {
        return Ok(None);
    };
    let expected_prefix = format!("0000000000000000000000000000000000000000 {expected_oid} ");
    let expected_suffix = format!("\t{unique_token}");
    if last.starts_with(&expected_prefix) && last.ends_with(&expected_suffix) {
        return Ok(Some(last.clone()));
    }
    Ok(None)
}

fn read_branch_reflog_lines_bounded(
    repo: &Repository,
    branch: &str,
) -> Result<Option<Vec<String>>> {
    use std::io::Read as _;
    const MAX_REFLOG_BYTES: u64 = 4 * 1024 * 1024;
    validate_branch_name(branch)?;
    let path = loose_local_branch_reflog_path(repo, branch);
    if !path_entry_exists(&path)? {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("failed to inspect branch reflog {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "branch reflog '{}' at {} is not a regular file",
            branch,
            path.display()
        );
    }
    if meta.len() > MAX_REFLOG_BYTES {
        bail!(
            "branch reflog '{}' exceeds {MAX_REFLOG_BYTES}-byte continuity inspection limit",
            branch
        );
    }
    let file = fs::File::open(&path)
        .with_context(|| format!("failed to open branch reflog {}", path.display()))?;
    let mut raw = String::new();
    file.take(MAX_REFLOG_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read branch reflog {}", path.display()))?;
    let lines: Vec<String> = raw
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Ok(None);
    }
    Ok(Some(lines))
}

fn verify_created_branch_ownership_continuity(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
    observed_branch_oid: Oid,
    action: &str,
) -> Result<()> {
    if !binding.branch_created_by_mars {
        bail!(
            "branch '{}' was not created by MARS before {action}; preserving it",
            binding.branch
        );
    }
    let created_oid = Oid::from_str(&binding.created_branch_oid)
        .context("managed worktree binding has malformed created_branch_oid")?;
    let Some(expected_line) = binding.created_branch_reflog_first_line.as_deref() else {
        bail!(
            "branch '{}' lacks creation-time unique reflog proof before {action}; preserving it",
            binding.branch
        );
    };
    if !expected_line.contains("\tmars-branch-incarnation:") {
        bail!(
            "branch '{}' creation-time reflog proof lacks MARS incarnation token before {action}; preserving it",
            binding.branch
        );
    }
    let Some(lines) = read_branch_reflog_lines_bounded(repo, &binding.branch)? else {
        bail!(
            "branch '{}' reflog is missing before {action}; preserving it",
            binding.branch
        );
    };
    if observed_branch_oid == created_oid {
        let Some(expected_stamp) = binding.created_branch_ref_stamp.as_ref() else {
            bail!(
                "branch '{}' lacks creation-time loose ref stamp before {action}; preserving it",
                binding.branch
            );
        };
        let Some(observed_stamp) = capture_loose_branch_ref_stamp(repo, &binding.branch)? else {
            bail!(
                "branch '{}' creation-time loose ref disappeared (e.g. packed or recreated) before {action}; preserving it",
                binding.branch
            );
        };
        if &observed_stamp != expected_stamp {
            bail!(
                "branch '{}' loose ref stamp changed since MARS creation before {action} (possible delete and recreate); preserving it",
                binding.branch
            );
        }
        if lines.last().map(String::as_str) != Some(expected_line) {
            bail!(
                "branch '{}' reflog creation entry changed since MARS creation before {action} (possible delete and recreate); preserving it",
                binding.branch
            );
        }
    } else {
        let matching_indices: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| (line == expected_line).then_some(idx))
            .collect();
        if matching_indices.len() != 1 {
            bail!(
                "branch '{}' unique creation reflog entry was not found uniquely before {action} (possible delete and recreate); preserving it",
                binding.branch
            );
        }
        let start_idx = matching_indices[0];
        let zero_oid = Oid::ZERO_SHA1;
        let mut expected_prev = zero_oid;
        for (offset, line) in lines[start_idx..].iter().enumerate() {
            let mut parts = line.split_whitespace();
            let old_oid = parts
                .next()
                .and_then(|s| Oid::from_str(s).ok())
                .with_context(|| {
                    format!(
                        "branch '{}' reflog entry {offset} has invalid old OID before {action}",
                        binding.branch
                    )
                })?;
            let new_oid = parts
                .next()
                .and_then(|s| Oid::from_str(s).ok())
                .with_context(|| {
                    format!(
                        "branch '{}' reflog entry {offset} has invalid new OID before {action}",
                        binding.branch
                    )
                })?;
            if new_oid == zero_oid {
                bail!(
                    "branch '{}' reflog contains an intermediate deletion (zero new OID) at entry {offset} before {action}; preserving it",
                    binding.branch
                );
            }
            if offset > 0 && old_oid == zero_oid {
                bail!(
                    "branch '{}' reflog contains a post-creation recreation (zero old OID) at entry {offset} before {action}; preserving it",
                    binding.branch
                );
            }
            if offset > 0 {
                if let Some((_, reflog_msg)) = line.split_once('\t') {
                    let lower = reflog_msg.trim().to_ascii_lowercase();
                    if lower.starts_with("branch: renamed") || lower.starts_with("branch: copied") {
                        bail!(
                            "branch '{}' reflog contains copied/renamed branch transition at entry {offset} before {action}; preserving it",
                            binding.branch
                        );
                    }
                }
            }
            if old_oid != expected_prev {
                bail!(
                    "branch '{}' reflog chain broke at entry {offset} (expected old OID {expected_prev}, observed {old_oid}) before {action} (possible delete and recreate); preserving it",
                    binding.branch
                );
            }
            if offset == 0 && new_oid != created_oid {
                bail!(
                    "branch '{}' reflog creation OID {new_oid} does not match recorded {created_oid} before {action}; preserving it",
                    binding.branch
                );
            }
            expected_prev = new_oid;
        }
        if expected_prev != observed_branch_oid {
            bail!(
                "branch '{}' reflog tip {expected_prev} does not match observed branch OID {observed_branch_oid} before {action}; preserving it",
                binding.branch
            );
        }
    }
    Ok(())
}

fn directory_has_any_regular_or_link_entry(dir: &Path, max_depth: usize) -> Result<bool> {
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((current, depth)) = stack.pop() {
        if depth > max_depth {
            return Ok(true);
        }
        for entry in fs::read_dir(&current)
            .with_context(|| format!("failed to read directory {}", current.display()))?
        {
            let entry =
                entry.with_context(|| format!("failed to read entry in {}", current.display()))?;
            let ft = entry
                .file_type()
                .with_context(|| format!("failed to inspect entry {}", entry.path().display()))?;
            if ft.is_dir() {
                stack.push((entry.path(), depth + 1));
            } else {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Checks `<metadata_dir>` for retained submodule Git metadata (`modules/`),
/// worktree-private Git references (`refs/`), or unfinished Git operation
/// markers (`rebase-merge`, `MERGE_HEAD`, etc.).
fn inspect_worktree_metadata_private_state(metadata_dir: &Path) -> Result<Option<String>> {
    let modules_dir = metadata_dir.join("modules");
    if path_entry_exists(&modules_dir)? {
        let meta = fs::symlink_metadata(&modules_dir).with_context(|| {
            format!(
                "failed to inspect worktree metadata modules path {}",
                modules_dir.display()
            )
        })?;
        if !meta.file_type().is_dir() {
            return Ok(Some(
                "managed worktree metadata contains non-directory modules entry; preserving lane"
                    .to_string(),
            ));
        }
        let mut entries = fs::read_dir(&modules_dir).with_context(|| {
            format!(
                "failed to read worktree metadata modules directory {}",
                modules_dir.display()
            )
        })?;
        if entries
            .next()
            .transpose()
            .with_context(|| {
                format!(
                    "failed to read entry in worktree metadata modules directory {}",
                    modules_dir.display()
                )
            })?
            .is_some()
        {
            return Ok(Some(
                "managed worktree metadata retains submodule Git directories under modules/; preserving lane"
                    .to_string(),
            ));
        }
    }

    let private_refs_dir = metadata_dir.join("refs");
    if path_entry_exists(&private_refs_dir)? {
        let meta = fs::symlink_metadata(&private_refs_dir).with_context(|| {
            format!(
                "failed to inspect worktree private refs path {}",
                private_refs_dir.display()
            )
        })?;
        if !meta.file_type().is_dir()
            || directory_has_any_regular_or_link_entry(&private_refs_dir, 16)?
        {
            return Ok(Some(
                "managed worktree metadata contains worktree-private Git references under refs/; preserving lane"
                    .to_string(),
            ));
        }
    }
    for marker in [
        "rebase-merge",
        "rebase-apply",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "BISECT_START",
        "sequencer",
    ] {
        if path_entry_exists(&metadata_dir.join(marker))? {
            return Ok(Some(format!(
                "managed worktree metadata has unfinished Git operation marker '{marker}'; preserving lane"
            )));
        }
    }
    // Recursively inspect metadata subdirectories for any hidden nested or bare
    // Git repository (ignoring the metadata root's own outer HEAD/gitdir layout).
    for entry in fs::read_dir(metadata_dir).with_context(|| {
        format!(
            "failed to scan worktree metadata subdirectories in {}",
            metadata_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "failed to read worktree metadata entry in {}",
                metadata_dir.display()
            )
        })?;
        let ft = entry.file_type().with_context(|| {
            format!(
                "failed to inspect worktree metadata entry {}",
                entry.path().display()
            )
        })?;
        if ft.is_dir() {
            if let Some(detail) = inspect_nested_git_boundaries(&entry.path(), false)? {
                return Ok(Some(detail));
            }
        }
    }
    Ok(None)
}

fn inspect_quarantined_metadata_private_state(
    metadata_root: &Path,
    metadata_quarantine: &Path,
    expected_identity: &FileIdentity,
) -> Result<Option<String>> {
    let quarantine_name = metadata_quarantine
        .file_name()
        .context("metadata quarantine path lacks a final component")?;
    let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
        quarantine_name,
        expected_identity,
    )?;
    #[cfg(target_os = "linux")]
    {
        let root = SafeRoot::open_existing(metadata_root)?;
        // Inspect both the original quarantine coordinate and the deterministic
        // cleanup coordinate used by `remove_quarantined_bound_directory`.
        for candidate_name in [quarantine_name, cleanup_name.as_os_str()] {
            if !root.direct_child_exists(candidate_name)? {
                continue;
            }
            if let Some(payload_root) = crate::safe_state::quarantined_payload_root(
                &root,
                candidate_name,
                expected_identity,
            )? {
                if let Some(detail) = inspect_worktree_metadata_private_state(payload_root.path())?
                {
                    return Ok(Some(detail));
                }
            }
        }
        Ok(None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let cleanup_path = metadata_root.join(&cleanup_name);
        for candidate in [metadata_quarantine, cleanup_path.as_path()] {
            if !path_entry_exists(candidate)? {
                continue;
            }
            let observed = identity_for_path(candidate).with_context(|| {
                format!(
                    "failed to verify identity of quarantined metadata path {}",
                    candidate.display()
                )
            })?;
            if &observed != expected_identity {
                bail!(
                    "quarantined metadata path {} has unexpected identity; refusing deletion",
                    candidate.display()
                );
            }
            if let Some(detail) = inspect_worktree_metadata_private_state(candidate)? {
                return Ok(Some(detail));
            }
        }
        Ok(None)
    }
}

fn inspect_quarantined_worktree_nested_repositories(
    worktree_root: &Path,
    worktree_quarantine: &Path,
    expected_identity: &FileIdentity,
    skip_top_level_git: bool,
) -> Result<Option<String>> {
    let quarantine_name = worktree_quarantine
        .file_name()
        .context("worktree quarantine path lacks a final component")?;
    let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
        quarantine_name,
        expected_identity,
    )?;
    #[cfg(target_os = "linux")]
    {
        let root = SafeRoot::open_existing(worktree_root)?;
        // Inspect both the original quarantine coordinate (direct or
        // container-backed) and the deterministic cleanup coordinate used by
        // `remove_quarantined_bound_directory`.
        for candidate_name in [quarantine_name, cleanup_name.as_os_str()] {
            if !root.direct_child_exists(candidate_name)? {
                continue;
            }
            if let Some(payload_root) = crate::safe_state::quarantined_payload_root(
                &root,
                candidate_name,
                expected_identity,
            )? {
                if skip_top_level_git {
                    if let Some(detail) =
                        inspect_populated_worktree_store_dirs(payload_root.path())?
                    {
                        return Ok(Some(detail));
                    }
                }
                if let Some(detail) =
                    inspect_nested_git_boundaries(payload_root.path(), skip_top_level_git)?
                {
                    return Ok(Some(detail));
                }
            }
        }
        Ok(None)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let cleanup_path = worktree_root.join(&cleanup_name);
        for candidate in [worktree_quarantine, cleanup_path.as_path()] {
            if !path_entry_exists(candidate)? {
                continue;
            }
            let observed = identity_for_path(candidate).with_context(|| {
                format!(
                    "failed to verify identity of quarantined worktree path {}",
                    candidate.display()
                )
            })?;
            if &observed != expected_identity {
                bail!(
                    "quarantined worktree path {} has unexpected identity; refusing deletion",
                    candidate.display()
                );
            }
            if skip_top_level_git {
                if let Some(detail) = inspect_populated_worktree_store_dirs(candidate)? {
                    return Ok(Some(detail));
                }
            }
            if let Some(detail) = inspect_nested_git_boundaries(candidate, skip_top_level_git)? {
                return Ok(Some(detail));
            }
        }
        Ok(None)
    }
}

fn inspect_populated_worktree_store_dirs(worktree_path: &Path) -> Result<Option<String>> {
    for entry in fs::read_dir(worktree_path).with_context(|| {
        format!(
            "failed to scan top-level worktree entries in {}",
            worktree_path.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "failed to read top-level worktree entry in {}",
                worktree_path.display()
            )
        })?;
        let name = entry.file_name();
        if crate::repo_map::is_ignored_worktree_store_path(Path::new(&name)) {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).with_context(|| {
                format!(
                    "failed to inspect ignored worktree-store path {}",
                    path.display()
                )
            })?;
            if !meta.file_type().is_dir() {
                return Ok(Some(format!(
                    "managed worktree contains non-directory worktree-store entry '{}'; preserving lane",
                    Path::new(&name).display()
                )));
            }
            let mut sub = fs::read_dir(&path).with_context(|| {
                format!(
                    "failed to read ignored worktree-store directory {}",
                    path.display()
                )
            })?;
            if sub
                .next()
                .transpose()
                .with_context(|| {
                    format!(
                        "failed to read entry in ignored worktree-store directory {}",
                        path.display()
                    )
                })?
                .is_some()
            {
                return Ok(Some(format!(
                    "managed worktree contains populated worktree-store directory '{}'; preserving lane",
                    Path::new(&name).display()
                )));
            }
        }
    }
    Ok(None)
}

/// Checks whether a worktree contains any populated submodule, retained
/// submodule Git metadata under `<metadata_dir>/modules/`, worktree-private
/// Git refs (`<metadata_dir>/refs/`), unfinished Git operation markers, or
/// nested repository / ignored worktree-store boundaries (`.worktrees/`,
/// `.worktrees-quarantine-*`, etc.).
fn inspect_nested_repositories_and_submodules(
    worktree_path: &Path,
    metadata_dir: &Path,
) -> Result<Option<String>> {
    // 1. Protect retained submodule metadata, worktree-private Git references,
    //    and unfinished Git operation markers under metadata_dir.
    if let Some(detail) = inspect_worktree_metadata_private_state(metadata_dir)? {
        return Ok(Some(detail));
    }

    // 2. Protect every ignored worktree-store directory (e.g. `.worktrees/`,
    //    `.worktrees-quarantine-*`) excluded by GC bounded status.
    if let Some(detail) = inspect_populated_worktree_store_dirs(worktree_path)? {
        return Ok(Some(detail));
    }

    // 3. Protect populated gitlink / submodule entries.
    let wt_repo = crate::git_repository::open(worktree_path).with_context(|| {
        format!(
            "failed to open managed worktree {} for submodule inspection",
            worktree_path.display()
        )
    })?;
    let mut gitlink_paths = BTreeSet::new();
    let index = wt_repo.index().with_context(|| {
        format!(
            "failed to open Git index in {} for submodule inspection",
            worktree_path.display()
        )
    })?;
    let mut index_gitlinks: BTreeMap<Vec<u8>, Oid> = BTreeMap::new();
    for entry in index.iter() {
        if entry.mode == u32::from(git2::FileMode::Commit) {
            let stage = (entry.flags & 0x3000) >> 12;
            if stage != 0 {
                return Ok(Some(
                    "managed worktree index contains unresolved gitlink conflict; preserving lane"
                        .to_string(),
                ));
            }
            index_gitlinks.insert(entry.path.clone(), entry.id);
            gitlink_paths.insert(git_path_bytes_to_path_buf(&entry.path)?);
        }
    }
    // Bounded Git status uses `--ignore-submodules=all`, which also suppresses
    // staged gitlink additions, deletions, and OID updates relative to HEAD.
    // Compare index gitlinks directly against HEAD's tree using byte-preserving
    // traversal so non-UTF-8 paths work and staged submodule changes cannot be
    // silently discarded.
    let head_tree = wt_repo
        .head()
        .with_context(|| {
            format!(
                "failed to inspect HEAD in {} for gitlink comparison",
                worktree_path.display()
            )
        })?
        .peel_to_tree()
        .with_context(|| {
            format!(
                "failed to peel HEAD tree in {} for gitlink comparison",
                worktree_path.display()
            )
        })?;
    let mut head_gitlinks: BTreeMap<Vec<u8>, Oid> = BTreeMap::new();
    let mut tree_stack: Vec<(Vec<u8>, git2::Tree<'_>)> = vec![(Vec::new(), head_tree)];
    while let Some((prefix, tree)) = tree_stack.pop() {
        for entry in tree.iter() {
            let mut full_path = prefix.clone();
            if !full_path.is_empty() {
                full_path.push(b'/');
            }
            full_path.extend_from_slice(entry.name_bytes());
            if entry.filemode() == i32::from(git2::FileMode::Commit) {
                head_gitlinks.insert(full_path, entry.id());
            } else if entry.kind() == Some(ObjectType::Tree) {
                let subtree = entry
                    .to_object(&wt_repo)
                    .and_then(|obj| obj.peel_to_tree())
                    .with_context(|| {
                        format!(
                            "failed to open HEAD subtree in {} for gitlink comparison",
                            worktree_path.display()
                        )
                    })?;
                tree_stack.push((full_path, subtree));
            }
        }
    }
    if index_gitlinks != head_gitlinks {
        return Ok(Some(
            "managed worktree has staged gitlink addition, deletion, or OID change relative to HEAD; preserving lane"
                .to_string(),
        ));
    }
    for sub in wt_repo.submodules().with_context(|| {
        format!(
            "failed to enumerate submodules in {}",
            worktree_path.display()
        )
    })? {
        gitlink_paths.insert(sub.path().to_path_buf());
    }
    for rel in gitlink_paths {
        let abs = worktree_path.join(&rel);
        let meta = match fs::symlink_metadata(&abs) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect submodule path {} in {}",
                        rel.display(),
                        worktree_path.display()
                    )
                });
            }
        };
        if !meta.file_type().is_dir() {
            return Ok(Some(format!(
                "managed worktree contains non-directory submodule entry '{}'; preserving lane",
                rel.display()
            )));
        }
        let mut entries = fs::read_dir(&abs).with_context(|| {
            format!(
                "failed to inspect submodule directory {} in {}",
                rel.display(),
                worktree_path.display()
            )
        })?;
        if entries
            .next()
            .transpose()
            .with_context(|| {
                format!(
                    "failed to read entry in submodule directory {} in {}",
                    rel.display(),
                    worktree_path.display()
                )
            })?
            .is_some()
        {
            return Ok(Some(format!(
                "managed worktree contains populated submodule '{}'; preserving lane",
                rel.display()
            )));
        }
    }

    // 4. Bounded walk for any independent nested `.git` repository boundary
    //    (excluding the worktree's own top-level `.git` file).
    inspect_nested_git_boundaries(worktree_path, true)
}

fn git_path_bytes_to_path_buf(bytes: &[u8]) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        let text = std::str::from_utf8(bytes)
            .context("non-UTF-8 gitlink path is unsupported on this platform")?;
        Ok(PathBuf::from(text))
    }
}

fn inspect_subtree_for_nested_repositories(root: &Path) -> Result<Option<String>> {
    inspect_nested_git_boundaries(root, false)
}

fn inspect_nested_git_boundaries(root: &Path, skip_top_level_git: bool) -> Result<Option<String>> {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited_entries = 0usize;
    const MAX_NESTED_SCAN_DEPTH: usize = 64;
    const MAX_NESTED_SCAN_ENTRIES: usize = MAX_WORKTREE_GC_SIZE_ENTRIES;
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_NESTED_SCAN_DEPTH {
            return Ok(Some(format!(
                "managed worktree exceeded nested repository scan depth at {}; preserving lane",
                dir.display()
            )));
        }
        let read_dir = fs::read_dir(&dir).with_context(|| {
            format!(
                "failed to scan directory {} for nested repository boundaries",
                dir.display()
            )
        })?;
        let mut has_head = false;
        let mut has_objects = false;
        let mut has_refs = false;
        let mut has_packed_refs = false;
        let mut has_config = false;
        let mut child_dirs = Vec::new();
        for entry in read_dir {
            visited_entries = visited_entries.saturating_add(1);
            if visited_entries > MAX_NESTED_SCAN_ENTRIES {
                return Ok(Some(
                    "managed worktree exceeded nested repository scan entry limit; preserving lane"
                        .to_string(),
                ));
            }
            let entry = entry.with_context(|| {
                format!(
                    "failed to read directory entry in {} during nested repository scan",
                    dir.display()
                )
            })?;
            let name = entry.file_name();
            let file_type = entry.file_type().with_context(|| {
                format!(
                    "failed to inspect entry type for {} during nested repository scan",
                    entry.path().display()
                )
            })?;
            if name == ".git" {
                // Only exempt the worktree's own top-level regular `.git`
                // pointer file; reject replacement directories, symlinks, or
                // any nested `.git` entry.
                if !skip_top_level_git || depth > 0 || !file_type.is_file() {
                    return Ok(Some(format!(
                        "managed worktree contains nested Git repository boundary at {}; preserving lane",
                        entry.path().display()
                    )));
                }
                continue;
            }
            if name == "HEAD" {
                has_head = true;
            } else if name == "objects" {
                has_objects = true;
            } else if name == "refs" {
                has_refs = true;
            } else if name == "packed-refs" {
                has_packed_refs = true;
            } else if name == "config" {
                has_config = true;
            }
            if file_type.is_dir() {
                child_dirs.push(entry.path());
            }
        }
        // Protect bare Git repositories and ambiguous Git administrative
        // directories (e.g., `HEAD` + `objects`/`refs`/`packed-refs`/`config`,
        // or `objects` + `refs`) using no-follow entry inspection.
        if (has_head && (has_objects || has_refs || has_packed_refs || has_config))
            || (has_objects && has_refs)
        {
            return Ok(Some(format!(
                "managed worktree contains nested bare Git repository or Git administrative directory at {}; preserving lane",
                dir.display()
            )));
        }
        for child_dir in child_dirs {
            stack.push((child_dir, depth + 1));
        }
    }
    Ok(None)
}

enum RunRetirementEligibilityCheck {
    Eligible {
        branch_oid: Oid,
        eligibility: RunRetirementBranchEligibility,
    },
    Ineligible {
        reason: RunLanePreservationReason,
        detail: String,
    },
}

fn inspect_direct_local_branch_oid(
    repo: &Repository,
    ref_name: &str,
) -> Result<Option<(Oid, git2::ReferenceType)>> {
    match repo.find_reference(ref_name) {
        Ok(reference) => {
            let kind = reference
                .kind()
                .with_context(|| format!("reference '{ref_name}' has unknown type"))?;
            if kind != git2::ReferenceType::Direct {
                return Ok(Some((Oid::ZERO_SHA1, kind)));
            }
            let oid = reference
                .target()
                .with_context(|| format!("direct reference '{ref_name}' has no target OID"))?;
            Ok(Some((oid, kind)))
        }
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("failed to inspect reference '{ref_name}'"))
        }
    }
}

fn evaluate_run_retirement_branch_eligibility(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
    integration_ref: Option<&str>,
) -> Result<RunRetirementEligibilityCheck> {
    let retiring_ref = format!("refs/heads/{}", binding.branch);
    let Some((branch_oid, branch_kind)) = inspect_direct_local_branch_oid(repo, &retiring_ref)?
    else {
        return Ok(RunRetirementEligibilityCheck::Ineligible {
            reason: RunLanePreservationReason::BranchTipMoved,
            detail: format!("managed branch '{}' no longer exists", binding.branch),
        });
    };
    if branch_kind != git2::ReferenceType::Direct {
        return Ok(RunRetirementEligibilityCheck::Ineligible {
            reason: RunLanePreservationReason::BranchTipMoved,
            detail: format!(
                "managed branch '{}' is not a direct reference",
                binding.branch
            ),
        });
    }
    if let Some(raw_integration_ref) = integration_ref {
        let canonical = match validate_run_retirement_integration_ref_format(
            raw_integration_ref,
            &binding.branch,
        ) {
            Ok(name) => name,
            Err(error) => {
                return Ok(RunRetirementEligibilityCheck::Ineligible {
                    reason: RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor,
                    detail: error.to_string(),
                });
            }
        };
        let Some((trunk_oid, trunk_kind)) = inspect_direct_local_branch_oid(repo, &canonical)?
        else {
            return Ok(RunRetirementEligibilityCheck::Ineligible {
                reason: RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor,
                detail: format!("integration reference '{canonical}' was not found"),
            });
        };
        if trunk_kind != git2::ReferenceType::Direct {
            return Ok(RunRetirementEligibilityCheck::Ineligible {
                reason: RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor,
                detail: format!("integration reference '{canonical}' is not a direct reference"),
            });
        }
        if repo.find_commit(trunk_oid).is_err() {
            return Ok(RunRetirementEligibilityCheck::Ineligible {
                reason: RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor,
                detail: format!("integration reference '{canonical}' does not point to a commit"),
            });
        }
        let is_merged = branch_oid == trunk_oid
            || repo
                .graph_descendant_of(trunk_oid, branch_oid)
                .context("failed to verify managed branch ancestry against integration ref")?;
        if !is_merged {
            return Ok(RunRetirementEligibilityCheck::Ineligible {
                reason: RunLanePreservationReason::IntegrationRefInvalidOrNotAncestor,
                detail: format!(
                    "managed branch '{}' ({branch_oid}) is not an ancestor of '{canonical}' ({trunk_oid})",
                    binding.branch
                ),
            });
        }
        Ok(RunRetirementEligibilityCheck::Eligible {
            branch_oid,
            eligibility: RunRetirementBranchEligibility::MergedInto {
                integration_ref: canonical,
            },
        })
    } else {
        let base_oid = Oid::from_str(&binding.base_oid)
            .context("managed worktree binding has malformed base OID")?;
        if branch_oid != base_oid {
            return Ok(RunRetirementEligibilityCheck::Ineligible {
                reason: RunLanePreservationReason::UniqueUnmergedCommits,
                detail: format!(
                    "managed branch '{}' ({branch_oid}) diverged from base OID {base_oid}",
                    binding.branch
                ),
            });
        }
        Ok(RunRetirementEligibilityCheck::Eligible {
            branch_oid,
            eligibility: RunRetirementBranchEligibility::ZeroCommit {
                base_oid: binding.base_oid.clone(),
            },
        })
    }
}

#[cfg(test)]
fn recover_pending_operations(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
) -> Result<()> {
    recover_pending_operations_with_authority(
        repo,
        store,
        lock,
        registry,
        None,
        CreationCleanliness::TestOnly,
    )
}

#[cfg(not(test))]
fn recover_pending_operations(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
) -> Result<()> {
    recover_pending_operations_without_creation_cleanliness(repo, store, lock, registry, None)
}

fn recover_pending_operations_with_creation_cleanliness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    recover_pending_operations_with_authority(repo, store, lock, registry, None, cleanliness)
}

#[cfg(any(not(test), unix))]
fn recover_pending_operations_without_creation_cleanliness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
) -> Result<()> {
    recover_pending_operations_without_creation_cleanliness_and_claims(
        repo,
        store,
        lock,
        registry,
        held_removal_lease,
        None,
    )
}

fn recover_pending_operations_without_creation_cleanliness_and_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    held_claims: Option<&LockedClaimsSnapshot>,
) -> Result<()> {
    let _ = recover_pending_operations_without_creation_cleanliness_inner(
        repo,
        store,
        lock,
        registry,
        held_removal_lease,
        held_claims,
        false,
        false,
    )?;
    Ok(())
}

fn recover_pending_operations_returning_preserved_with_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_claims: Option<&LockedClaimsSnapshot>,
) -> Result<BTreeSet<String>> {
    recover_pending_operations_without_creation_cleanliness_inner(
        repo,
        store,
        lock,
        registry,
        None,
        held_claims,
        false,
        true,
    )
}

fn recover_pending_operations_skipping_removals_with_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_claims: Option<&LockedClaimsSnapshot>,
) -> Result<()> {
    let _ = recover_pending_operations_without_creation_cleanliness_inner(
        repo,
        store,
        lock,
        registry,
        None,
        held_claims,
        true,
        false,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn recover_pending_operations_without_creation_cleanliness_inner(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    held_claims: Option<&LockedClaimsSnapshot>,
    skip_removals: bool,
    isolate_gc_recovery_errors: bool,
) -> Result<BTreeSet<String>> {
    let names = registry.operations.keys().cloned().collect::<Vec<_>>();
    for name in &names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != *name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        if operation.kind != ManagedWorktreeOperationKind::Create {
            continue;
        }
        // A live checkout lease is not cleanliness authority. Skip that
        // operation and let unrelated removals proceed. Any create whose
        // lease is free still fails closed, with no registry mutation.
        match store.admit_create_recovery(lock, name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(_) => bail!(
                "managed worktree create recovery requires a capability-bound repository cleanliness input"
            ),
        }
    }

    let pending_names = registry
        .records
        .iter()
        .filter(|(_, binding)| binding.creation_lock_pending)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    for name in &pending_names {
        store.verify_authenticated_registry(lock, registry)?;
        let binding = registry
            .records
            .get(name)
            .context("pending creation lock disappeared during admission")?;
        if binding.name != *name || !binding.creation_lock_pending {
            bail!("pending creation lock '{name}' is not an authenticated pending record");
        }
        match store.admit_create_recovery(lock, name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(_) => bail!(
                "managed worktree create recovery requires a capability-bound repository cleanliness input"
            ),
        }
    }

    let mut preserved = BTreeSet::new();
    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(&name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        if operation.kind == ManagedWorktreeOperationKind::Create {
            continue;
        }
        if skip_removals {
            continue;
        }
        match recover_remove_operation_with_lease_and_claims_inner(
            repo,
            store,
            lock,
            registry,
            operation,
            held_removal_lease,
            held_claims,
            &worktree_target_liveness,
            isolate_gc_recovery_errors,
        )? {
            RemoveRecoveryOutcome::Completed => {}
            RemoveRecoveryOutcome::AbortedPreserved { .. }
            | RemoveRecoveryOutcome::DeferredPreserved { .. } => {
                preserved.insert(name);
            }
        }
    }
    store.verify_authenticated_registry(lock, registry)?;
    Ok(preserved)
}

fn recover_pending_operations_with_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_claims: Option<&LockedClaimsSnapshot>,
) -> Result<()> {
    recover_pending_operations_without_creation_cleanliness_and_claims(
        repo,
        store,
        lock,
        registry,
        None,
        held_claims,
    )
}

fn recover_pending_operations_with_creation_cleanliness_and_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
    held_claims: Option<&LockedClaimsSnapshot>,
) -> Result<()> {
    recover_pending_operations_with_authority_and_claims(
        repo,
        store,
        lock,
        registry,
        None,
        held_claims,
        cleanliness,
    )
}

fn recover_pending_operations_with_authority(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    recover_pending_operations_with_authority_and_claims(
        repo,
        store,
        lock,
        registry,
        held_removal_lease,
        None,
        cleanliness,
    )
}

fn recover_pending_operations_with_authority_and_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    held_claims: Option<&LockedClaimsSnapshot>,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let names = registry.operations.keys().cloned().collect::<Vec<_>>();
    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(&name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        match operation.kind {
            ManagedWorktreeOperationKind::Create => {
                recover_create_operation(repo, store, lock, registry, operation, cleanliness)?
            }
            ManagedWorktreeOperationKind::Remove => {
                let _ = recover_remove_operation_with_lease_and_claims(
                    repo,
                    store,
                    lock,
                    registry,
                    operation,
                    held_removal_lease,
                    held_claims,
                    &worktree_target_liveness,
                )?;
            }
        }
    }
    reconcile_creation_locks(repo, store, lock, registry, cleanliness)
}

enum RemoveRecoveryOutcome {
    Completed,
    AbortedPreserved {
        reason: RunLanePreservationReason,
        detail: String,
    },
    /// Pending GC removal deferred due to an expected preservation condition
    /// (nested repository/submodule or private Git metadata), keeping the
    /// pending operation intact while letting unrelated GC lanes proceed.
    DeferredPreserved {
        #[allow(dead_code)]
        detail: String,
    },
}

#[cfg(test)]
#[allow(dead_code)]
fn recover_remove_operation_with_lease_using_target_liveness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<()> {
    let _ = recover_remove_operation_with_lease_and_claims(
        repo,
        store,
        lock,
        registry,
        operation,
        held_removal_lease,
        None,
        target_liveness,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn recover_remove_operation_with_lease_and_claims(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    held_claims: Option<&LockedClaimsSnapshot>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<RemoveRecoveryOutcome> {
    recover_remove_operation_with_lease_and_claims_inner(
        repo,
        store,
        lock,
        registry,
        operation,
        held_removal_lease,
        held_claims,
        target_liveness,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn recover_remove_operation_with_lease_and_claims_inner(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    held_claims: Option<&LockedClaimsSnapshot>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
    defer_gc_preservation: bool,
) -> Result<RemoveRecoveryOutcome> {
    let name = operation.name.clone();
    let _lease = if let Some(lease) =
        held_removal_lease.filter(|lease| lease.name.as_str() == name.as_str())
    {
        store.verify_removal_lease_current(lock, lease)?;
        None
    } else if remove_phase_supports_off_lock_deletion(operation.phase) {
        match store.admit_remove_recovery(lock, &name)? {
            RemoveRecoveryAdmission::Busy => return Ok(RemoveRecoveryOutcome::Completed),
            RemoveRecoveryAdmission::Admitted(lease) => Some(*lease),
        }
    } else {
        Some(
            store
                .try_acquire_worktree_removal_lease(lock, &name)
                .with_context(|| {
                    format!(
                        "managed worktree '{name}' has an active cooperative execution lease; pending removal remains durable"
                    )
                })?,
        )
    };
    recover_remove_operation(
        repo,
        store,
        lock,
        registry,
        operation,
        held_claims,
        target_liveness,
        defer_gc_preservation,
    )
}

/// Two-phase explicit removal that keeps `managed_worktrees.lock` narrow:
/// - Phase 1 (brief lock): atomically quarantine the worktree directory and
///   Git metadata directory, persist `MetadataQuarantined`, and release the
///   global registry lock while keeping the per-incarnation removal lease.
/// - Off-lock I/O: recursively delete both quarantined trees and optionally
///   compare-and-delete the branch without serializing unrelated lanes.
/// - Phase 2 (brief lock): re-acquire the registry lock, revalidate the exact
///   operation and incarnation, verify originals and quarantines are absent,
///   and commit the final record/operation retirement in one save.
fn execute_owned_explicit_remove(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: ManagedWorktreeRegistryLock,
    mut registry: ManagedWorktreeRegistry,
    mut operation: ManagedWorktreeOperation,
    removal_lease: &ManagedWorktreeRemovalLease,
) -> Result<()> {
    let binding = operation.binding.clone().with_context(|| {
        format!(
            "remove operation '{}' has no create-time binding",
            operation.name
        )
    })?;
    let expected_branch_oid = operation
        .expected_branch_oid
        .as_deref()
        .map(Oid::from_str)
        .transpose()
        .context("remove operation has malformed expected branch OID")?;
    if operation.delete_branch && !binding.branch_created_by_mars {
        bail!(
            "remove operation '{}' cannot delete a branch that predates MARS",
            operation.name
        );
    }

    store.verify_removal_lease_current(&lock, removal_lease)?;
    store.verify_authenticated_registry(&lock, &registry)?;

    // Phase 1a: Atomically quarantine the worktree directory under brief lock.
    let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
    let path_exists = path_entry_exists(&binding.path)?;
    let quarantine_exists = path_entry_exists(&worktree_quarantine)?;
    let prepared_quarantine = path_exists
        && quarantine_exists
        && prepared_bound_directory_quarantine(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            &binding.path_identity,
        )?;
    if path_exists == quarantine_exists && !prepared_quarantine {
        bail!(
            "remove operation '{}' requires exactly one of its worktree source and quarantine to exist",
            operation.name
        );
    }
    let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
    let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
    let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
    if !metadata_exists || metadata_quarantine_exists {
        bail!(
            "remove operation '{}' metadata state is inconsistent before worktree quarantine",
            operation.name
        );
    }
    verify_recovering_branch(
        repo,
        &binding,
        expected_branch_oid,
        operation.delete_branch,
        true,
    )?;
    if operation.delete_branch {
        ensure_branch_not_checked_out_elsewhere(
            repo,
            &binding.branch,
            Some(&binding.name),
            "managed worktree removal",
        )?;
    }
    if path_exists {
        let verified = verify_managed_worktree_binding(
            repo,
            &store.repository,
            &binding,
            operation.delete_branch,
        )?;
        let current_target = gc_target_if_present(&verified.path)?;
        if let Some(target) = current_target.as_ref() {
            match worktree_target_liveness(target) {
                #[cfg(target_os = "linux")]
                WorktreeTargetLiveness::Clear => {}
                #[cfg(target_os = "linux")]
                WorktreeTargetLiveness::Live(evidence) => bail!(
                    "pending removal '{}' refused target liveness state=live before quarantine: {}",
                    operation.name,
                    serde_json::to_string(&evidence)
                        .context("failed to encode target liveness evidence")?
                ),
                WorktreeTargetLiveness::Unknown(evidence) => bail!(
                    "pending removal '{}' refused target liveness state=unknown before quarantine: {}",
                    operation.name,
                    serde_json::to_string(&evidence)
                        .context("failed to encode target liveness evidence")?
                ),
            }
        }
        if !operation.force {
            ensure_clean_worktree(&verified.path).with_context(|| {
                format!(
                    "pending explicit removal '{}' requires a clean worktree",
                    operation.name
                )
            })?;
        }
    }
    ensure_removal_worktree_lock(repo, &binding)?;
    let worktree_quarantine_identity = quarantine_bound_directory(
        &binding.root,
        &binding.path,
        &worktree_quarantine,
        &binding.path_identity,
    )?;
    operation.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
    operation.worktree_quarantine_identity = Some(worktree_quarantine_identity.clone());
    registry
        .operations
        .insert(operation.name.clone(), operation.clone());
    store.save(&lock, &mut registry)?;

    // Phase 1b: Atomically quarantine the Git metadata directory under brief lock.
    let metadata_root = store.repository.common_dir.join("worktrees");
    if path_entry_exists(&binding.metadata_dir)? {
        verify_metadata_binding_after_worktree_removal(&store.repository, &binding)?;
        ensure_removal_worktree_lock(repo, &binding)?;
    }
    let metadata_quarantine_identity = quarantine_bound_directory(
        &metadata_root,
        &binding.metadata_dir,
        &metadata_quarantine,
        &binding.metadata_dir_identity,
    )?;
    operation.phase = ManagedWorktreeOperationPhase::MetadataQuarantined;
    operation.metadata_quarantine_identity = Some(metadata_quarantine_identity.clone());
    registry
        .operations
        .insert(operation.name.clone(), operation.clone());
    store.save(&lock, &mut registry)?;

    let quarantined_operation = operation.clone();
    // Release the global registry lock while keeping the per-incarnation
    // removal lease held. Any crash during off-lock deletion drops the lease
    // and leaves `MetadataQuarantined` durable for exact idempotent recovery.
    drop(registry);
    drop(lock);
    run_remove_off_lock_gap_hook();

    // Off-lock heavy I/O: recursive deletion of both quarantined trees.
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    remove_quarantined_bound_directory(
        &binding.root,
        &worktree_quarantine,
        &worktree_quarantine_identity,
    )?;
    remove_quarantined_bound_directory(
        &metadata_root,
        &metadata_quarantine,
        &metadata_quarantine_identity,
    )?;

    // Phase 2 (brief lock): revalidate exact operation/incarnation, run
    // optional transactional branch deletion, and retire the managed record
    // and operation in one commit.
    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    store.verify_removal_lease_current(&lock, removal_lease)?;
    if registry.operations.get(&quarantined_operation.name) != Some(&quarantined_operation) {
        bail!(
            "remove operation '{}' changed during off-lock quarantine deletion",
            quarantined_operation.name
        );
    }
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    if path_entry_exists(&worktree_quarantine)? || path_entry_exists(&metadata_quarantine)? {
        bail!(
            "remove operation '{}' quarantine directory reappeared before finalization",
            quarantined_operation.name
        );
    }
    if quarantined_operation.delete_branch {
        let expected = expected_branch_oid.context("remove operation lacks expected branch OID")?;
        compare_and_delete_local_branch(
            repo,
            &binding.branch,
            expected,
            true,
            "managed worktree removal",
        )?;
    }
    registry.records.remove(&quarantined_operation.name);
    registry.operations.remove(&quarantined_operation.name);
    registry
        .target_quarantines
        .remove(&quarantined_operation.name);
    store.save(&lock, &mut registry)?;
    Ok(())
}

/// Two-phase off-lock run-lane retirement matching `execute_owned_explicit_remove`:
/// - Phase 1 (brief lock): re-verify lease, binding, claims, and fast boundary
///   invariants, persist `RemovePrepared` -> `WorktreeQuarantined` ->
///   `MetadataQuarantined` with atomic `renameat` quarantine, and release
///   `managed_worktrees.lock` while retaining the per-incarnation removal lease.
/// - Off-lock heavy I/O: inspect quarantined trees for late nested repos /
///   private metadata and recursively delete both quarantined directories.
/// - Phase 2 (brief lock): re-acquire `managed_worktrees.lock`, revalidate the
///   exact operation and incarnation, run transactional branch deletion with
///   `branch_delete_attempted` journaling, and commit final retirement.
#[allow(clippy::too_many_arguments)]
fn execute_owned_run_retirement_remove(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    binding: &ManagedWorktreeBinding,
    expected_branch_oid: Oid,
    eligibility: RunRetirementBranchEligibility,
    target_snapshot: ManagedGcTargetSnapshot,
    claim_owner_agent_id: Option<String>,
    retiring_branch_ref_stamp: BranchRefStamp,
    removal_lease: &ManagedWorktreeRemovalLease,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<RemoveRecoveryOutcome> {
    let worktree_quarantine = deterministic_remove_quarantine_path(
        &binding.root,
        "worktree",
        &binding.name,
        &binding.path_identity,
    );
    let metadata_root = store.repository.common_dir.join("worktrees");
    let metadata_quarantine = deterministic_remove_quarantine_path(
        &metadata_root,
        "metadata",
        &binding.name,
        &binding.metadata_dir_identity,
    );

    run_remove_pre_quarantine_hook();

    let integration_ref = match &eligibility {
        RunRetirementBranchEligibility::ZeroCommit { .. } => None,
        RunRetirementBranchEligibility::MergedInto { integration_ref } => {
            Some(integration_ref.as_str())
        }
    };

    // Phase 1 (brief lock): re-verify quarantine-boundary invariants and
    // atomically quarantine worktree & metadata directories.
    let (quarantined_operation, worktree_quarantine_identity, metadata_quarantine_identity) = {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        store.verify_removal_lease_current(&lock, removal_lease)?;
        store.verify_authenticated_registry(&lock, &registry)?;
        if registry.operations.contains_key(&binding.name) {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::PendingOperationPresent,
                detail: "lane acquired a pending managed worktree operation before quarantine"
                    .to_string(),
            });
        }
        if registry.records.get(&binding.name) != Some(binding) {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::IncarnationMismatch,
                detail: "managed worktree binding changed before run retirement quarantine"
                    .to_string(),
            });
        }
        if registry.operations.len() >= MAX_MANAGED_OPERATIONS {
            bail!("managed worktree registry has no remaining operation capacity");
        }
        let path_exists = path_entry_exists(&binding.path)?;
        let quarantine_exists = path_entry_exists(&worktree_quarantine)?;
        let prepared_quarantine = path_exists
            && quarantine_exists
            && prepared_bound_directory_quarantine(
                &binding.root,
                &binding.path,
                &worktree_quarantine,
                &binding.path_identity,
            )?;
        if !path_exists || (quarantine_exists && !prepared_quarantine) {
            bail!(
                "run retirement '{}' worktree state is inconsistent before quarantine",
                binding.name
            );
        }
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        if !metadata_exists || metadata_quarantine_exists {
            bail!(
                "run retirement '{}' metadata state is inconsistent before quarantine",
                binding.name
            );
        }
        let verified = verify_managed_worktree_binding(repo, &store.repository, binding, true)?;
        if let Some(foreign_reason) = inspect_foreign_worktree_lock(repo, binding)? {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::ForeignWorktreeLock,
                detail: foreign_reason,
            });
        }
        if let Err(checkout_error) = ensure_branch_not_checked_out_elsewhere(
            repo,
            &binding.branch,
            Some(&binding.name),
            "managed run lane retirement",
        ) {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::BranchCheckedOutElsewhere,
                detail: checkout_error.to_string(),
            });
        }
        match gc_worktree_dirtiness(&verified.path)? {
            WorktreeGcDirtiness::Clean => {}
            WorktreeGcDirtiness::TrackedDirty(_) | WorktreeGcDirtiness::UntrackedOnly(_) => {
                return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                    reason: RunLanePreservationReason::DirtyWorktree,
                    detail: "managed worktree became dirty before quarantine".to_string(),
                });
            }
        }
        if let Some(submodule_detail) =
            inspect_nested_repositories_and_submodules(&verified.path, &binding.metadata_dir)?
        {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::PopulatedSubmodule,
                detail: submodule_detail,
            });
        }
        match evaluate_run_retirement_branch_eligibility(repo, binding, integration_ref)? {
            RunRetirementEligibilityCheck::Eligible { branch_oid, .. }
                if branch_oid == expected_branch_oid =>
            {
                if let Err(ownership_error) = verify_created_branch_ownership_continuity(
                    repo,
                    binding,
                    branch_oid,
                    "managed run lane retirement",
                ) {
                    return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                        reason: RunLanePreservationReason::BranchNotOwnedByMars,
                        detail: ownership_error.to_string(),
                    });
                }
                if let Err(stamp_error) = verify_retiring_branch_ref_stamp(
                    repo,
                    &binding.branch,
                    Some(&retiring_branch_ref_stamp),
                    "managed run lane retirement",
                ) {
                    return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                        reason: RunLanePreservationReason::BranchNotOwnedByMars,
                        detail: stamp_error.to_string(),
                    });
                }
            }
            RunRetirementEligibilityCheck::Eligible { branch_oid, .. } => {
                return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                    reason: RunLanePreservationReason::BranchTipMoved,
                    detail: format!(
                        "managed branch '{}' moved to {branch_oid} before quarantine",
                        binding.branch
                    ),
                });
            }
            RunRetirementEligibilityCheck::Ineligible { reason, detail } => {
                return Ok(RemoveRecoveryOutcome::AbortedPreserved { reason, detail });
            }
        }
        let pre_quarantine_target = gc_target_if_present(&verified.path)?;
        if let Err(error) = ensure_gc_target_snapshot_matches(
            &binding.name,
            &target_snapshot,
            pre_quarantine_target.as_ref(),
        ) {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::TargetLiveOrUnknown,
                detail: error.to_string(),
            });
        }
        if let Some(target_dir) = pre_quarantine_target.as_ref() {
            match target_liveness(target_dir) {
                #[cfg(target_os = "linux")]
                WorktreeTargetLiveness::Clear => {}
                #[cfg(target_os = "linux")]
                WorktreeTargetLiveness::Live(evidence) => {
                    return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                        reason: RunLanePreservationReason::TargetLiveOrUnknown,
                        detail: format!(
                            "run retirement '{}' target became live before quarantine: {}",
                            binding.name,
                            serde_json::to_string(&evidence)
                                .context("failed to encode target liveness evidence")?
                        ),
                    });
                }
                WorktreeTargetLiveness::Unknown(evidence) => {
                    return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                        reason: RunLanePreservationReason::TargetLiveOrUnknown,
                        detail: format!(
                            "run retirement '{}' target liveness became unknown before quarantine: {}",
                            binding.name,
                            serde_json::to_string(&evidence)
                                .context("failed to encode target liveness evidence")?
                        ),
                    });
                }
            }
        }
        let mut operation = ManagedWorktreeOperation {
            kind: ManagedWorktreeOperationKind::Remove,
            relative_paths: false,
            phase: ManagedWorktreeOperationPhase::RemovePrepared,
            name: binding.name.clone(),
            root: binding.root.clone(),
            root_identity: binding.root_identity.clone(),
            path: binding.path.clone(),
            prepared_path_identity: Some(binding.path_identity.clone()),
            staging_root: None,
            staging_root_identity: None,
            staging_path: None,
            staged_path_identity: None,
            staged_metadata: None,
            branch: binding.branch.clone(),
            base_oid: binding.base_oid.clone(),
            branch_preexisting_oid: None,
            branch_ownership: ManagedBranchOwnership::CreatedByMars,
            owned_branch_oid: Some(binding.created_branch_oid.clone()),
            created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
            created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
            binding: Some(binding.clone()),
            delete_branch: true,
            force: true,
            expected_branch_oid: Some(expected_branch_oid.to_string()),
            gc_dirtiness_checksum: None,
            removal_safety: Some(ManagedRemovalSafety::RunRetirement {
                target: target_snapshot.clone(),
                eligibility: eligibility.clone(),
                claim_owner_agent_id: claim_owner_agent_id.clone(),
                retiring_branch_ref_stamp: Some(retiring_branch_ref_stamp.clone()),
                branch_delete_attempted: false,
            }),
            worktree_quarantine_path: Some(worktree_quarantine.clone()),
            worktree_quarantine_identity: None,
            metadata_quarantine_path: Some(metadata_quarantine.clone()),
            metadata_quarantine_identity: None,
        };
        registry
            .operations
            .insert(binding.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;

        let claims_guard = try_lock_gc_claims_or_absent_guard(repo)?;
        let claim_active = claims_guard.claims().iter().any(|claim| {
            claim.agent_id == binding.name
                || claim_owner_agent_id
                    .as_deref()
                    .is_some_and(|owner| claim.agent_id == owner)
        });
        if claim_active {
            claims_guard.verify()?;
            return abort_prepared_run_retirement(
                repo,
                store,
                &lock,
                &mut registry,
                binding,
                &worktree_quarantine,
                prepared_quarantine,
                (
                    RunLanePreservationReason::ActiveClaim,
                    "managed worktree lane acquired an active durable path claim before quarantine"
                        .to_string(),
                ),
            );
        }
        let boundary_target = gc_target_if_present(&binding.path)?;
        if let Err(error) = ensure_gc_target_snapshot_matches(
            &binding.name,
            &target_snapshot,
            boundary_target.as_ref(),
        ) {
            claims_guard.verify()?;
            return abort_prepared_run_retirement(
                repo,
                store,
                &lock,
                &mut registry,
                binding,
                &worktree_quarantine,
                prepared_quarantine,
                (
                    RunLanePreservationReason::TargetLiveOrUnknown,
                    error.to_string(),
                ),
            );
        }
        ensure_removal_worktree_lock(repo, binding)?;
        let quarantine_result = quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            &binding.path_identity,
        );
        let worktree_quarantine_identity =
            finish_with_neutral_claim_lock_verification(quarantine_result, claims_guard.verify())?;
        operation.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
        operation.worktree_quarantine_identity = Some(worktree_quarantine_identity.clone());
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;

        verify_metadata_binding_after_worktree_removal(&store.repository, binding)?;
        if let Some(detail) = inspect_worktree_metadata_private_state(&binding.metadata_dir)? {
            bail!("{detail}");
        }
        ensure_removal_worktree_lock(repo, binding)?;
        let metadata_quarantine_identity = quarantine_bound_directory(
            &metadata_root,
            &binding.metadata_dir,
            &metadata_quarantine,
            &binding.metadata_dir_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataQuarantined;
        operation.metadata_quarantine_identity = Some(metadata_quarantine_identity.clone());
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;
        (
            operation,
            worktree_quarantine_identity,
            metadata_quarantine_identity,
        )
    };
    run_remove_off_lock_gap_hook();

    // Off-lock heavy I/O: post-quarantine inspection and recursive deletion of
    // both quarantined trees while `managed_worktrees.lock` is free.
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    ensure_branch_not_checked_out_elsewhere(
        repo,
        &binding.branch,
        None,
        "managed run lane retirement",
    )?;
    match evaluate_run_retirement_branch_eligibility(repo, binding, integration_ref)? {
        RunRetirementEligibilityCheck::Eligible { branch_oid, .. }
            if branch_oid == expected_branch_oid => {}
        RunRetirementEligibilityCheck::Eligible { branch_oid, .. } => {
            bail!(
                "managed branch '{}' moved to {branch_oid} before quarantined directory deletion; preserving quarantined lane",
                binding.branch
            );
        }
        RunRetirementEligibilityCheck::Ineligible { detail, .. } => {
            bail!(
                "managed run lane retirement '{}' became ineligible before quarantined directory deletion ({detail}); preserving quarantined lane",
                binding.name
            );
        }
    }
    if let Some(detail) = inspect_quarantined_worktree_nested_repositories(
        &binding.root,
        &worktree_quarantine,
        &worktree_quarantine_identity,
        true,
    )? {
        bail!("{detail}");
    }
    if let Some(detail) = inspect_quarantined_metadata_private_state(
        &metadata_root,
        &metadata_quarantine,
        &metadata_quarantine_identity,
    )? {
        bail!("{detail}");
    }
    remove_quarantined_bound_directory(
        &binding.root,
        &worktree_quarantine,
        &worktree_quarantine_identity,
    )?;
    remove_quarantined_bound_directory(
        &metadata_root,
        &metadata_quarantine,
        &metadata_quarantine_identity,
    )?;

    // Phase 2 (brief lock): revalidate exact operation/incarnation, commit
    // transactional branch deletion with `branch_delete_attempted`, and retire.
    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    store.verify_removal_lease_current(&lock, removal_lease)?;
    if registry.operations.get(&quarantined_operation.name) != Some(&quarantined_operation) {
        bail!(
            "run retirement operation '{}' changed during off-lock quarantine deletion",
            quarantined_operation.name
        );
    }
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    if path_entry_exists(&worktree_quarantine)? || path_entry_exists(&metadata_quarantine)? {
        bail!(
            "run retirement operation '{}' quarantine directory reappeared before finalization",
            quarantined_operation.name
        );
    }
    let mut operation = quarantined_operation;
    operation.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
    let mut mark_delete_attempted = || -> Result<()> {
        if let Some(ManagedRemovalSafety::RunRetirement {
            branch_delete_attempted,
            ..
        }) = operation.removal_safety.as_mut()
        {
            *branch_delete_attempted = true;
        }
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(&lock, &mut registry)
    };
    compare_and_delete_run_retirement_branch(
        repo,
        binding,
        expected_branch_oid,
        &eligibility,
        Some(&retiring_branch_ref_stamp),
        true,
        "managed run lane retirement",
        &mut mark_delete_attempted,
    )?;
    registry.records.remove(&operation.name);
    registry.operations.remove(&operation.name);
    registry.target_quarantines.remove(&operation.name);
    store.save(&lock, &mut registry)?;
    Ok(RemoveRecoveryOutcome::Completed)
}

/// Two-phase off-lock GC removal matching `execute_owned_explicit_remove`:
/// - Phase 1 (brief lock): verify lease/binding/target/claims, atomically
///   quarantine worktree & metadata directories, persist `MetadataQuarantined`,
///   and drop `managed_worktrees.lock` while keeping `removal_lease`.
/// - Off-lock heavy I/O: inspect quarantined payload for late nested repos /
///   private metadata and recursively delete both quarantined directories.
/// - Phase 2 (brief lock): revalidate operation/incarnation and commit final
///   record/operation retirement.
#[allow(clippy::too_many_arguments)]
fn execute_owned_gc_remove(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    binding: &ManagedWorktreeBinding,
    expected_branch_oid: Oid,
    removal_lease: &ManagedWorktreeRemovalLease,
    dirtiness: ManagedGcDirtinessSnapshot,
    target_snapshot: ManagedGcTargetSnapshot,
    held_claims: Option<&LockedClaimsSnapshot>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<RemoveRecoveryOutcome> {
    let worktree_quarantine = deterministic_remove_quarantine_path(
        &binding.root,
        "worktree",
        &binding.name,
        &binding.path_identity,
    );
    let metadata_root = store.repository.common_dir.join("worktrees");
    let metadata_quarantine = deterministic_remove_quarantine_path(
        &metadata_root,
        "metadata",
        &binding.name,
        &binding.metadata_dir_identity,
    );

    run_remove_pre_quarantine_hook();

    // Phase 1 (brief lock): re-verify quarantine-boundary invariants and
    // atomically quarantine worktree & metadata directories.
    let (quarantined_operation, worktree_quarantine_identity, metadata_quarantine_identity) = {
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        store.verify_removal_lease_current(&lock, removal_lease)?;
        store.verify_authenticated_registry(&lock, &registry)?;
        if registry.operations.contains_key(&binding.name)
            || registry.records.get(&binding.name) != Some(binding)
        {
            return Ok(RemoveRecoveryOutcome::DeferredPreserved {
                detail: format!(
                    "managed worktree '{}' state changed before GC quarantine",
                    binding.name
                ),
            });
        }
        if registry.operations.len() >= MAX_MANAGED_OPERATIONS {
            bail!("managed worktree registry has no remaining operation capacity");
        }
        let path_exists = path_entry_exists(&binding.path)?;
        let quarantine_exists = path_entry_exists(&worktree_quarantine)?;
        let prepared_quarantine = path_exists
            && quarantine_exists
            && prepared_bound_directory_quarantine(
                &binding.root,
                &binding.path,
                &worktree_quarantine,
                &binding.path_identity,
            )?;
        if !path_exists || (quarantine_exists && !prepared_quarantine) {
            bail!(
                "GC remove operation '{}' requires intact worktree source before quarantine",
                binding.name
            );
        }
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        if !metadata_exists || metadata_quarantine_exists {
            bail!(
                "GC remove operation '{}' metadata state is inconsistent before quarantine",
                binding.name
            );
        }
        verify_recovering_branch(repo, binding, Some(expected_branch_oid), false, true)?;
        let verified = verify_managed_worktree_binding(repo, &store.repository, binding, false)?;
        if let Some(detail) =
            inspect_nested_repositories_and_submodules(&verified.path, &binding.metadata_dir)?
        {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::PopulatedSubmodule,
                detail,
            });
        }
        let current_dirtiness = gc_worktree_dirtiness(&verified.path)?;
        let current_snapshot = match managed_gc_dirtiness_snapshot(&current_dirtiness) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                    reason: RunLanePreservationReason::DirtyWorktree,
                    detail: format!(
                        "GC remove operation '{}' observed tracked changes before quarantine",
                        binding.name
                    ),
                });
            }
        };
        if current_snapshot != dirtiness {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::DirtyWorktree,
                detail: format!(
                    "GC remove operation '{}' dirtiness changed before quarantine",
                    binding.name
                ),
            });
        }
        let boundary_target = gc_target_if_present(&verified.path)?;
        if ensure_gc_target_snapshot_matches(
            &binding.name,
            &target_snapshot,
            boundary_target.as_ref(),
        )
        .is_err()
        {
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::TargetLiveOrUnknown,
                detail: format!(
                    "GC remove operation '{}' target identity changed before quarantine",
                    binding.name
                ),
            });
        }
        if let Some(target_dir) = boundary_target.as_ref() {
            if gc_target_liveness_protection(target_dir, &|target| target_liveness(target))
                .is_some()
            {
                return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                    reason: RunLanePreservationReason::TargetLiveOrUnknown,
                    detail: format!(
                        "GC remove operation '{}' target became live or unknown before quarantine",
                        binding.name
                    ),
                });
            }
        }
        let retry_owner = binding
            .name
            .rsplit_once(".attempt-")
            .map(|(owner, _)| owner);
        let claim_matches = |claims: &[crate::sync::PathClaim]| {
            claims.iter().any(|claim| {
                claim.agent_id == binding.name
                    || retry_owner.is_some_and(|owner| claim.agent_id == owner)
            })
        };
        let mut local_claims_guard: Option<LockedClaimsSnapshot> = None;
        let claim_active = if let Some(snapshot) = held_claims {
            claim_matches(snapshot.claims())
        } else {
            let snapshot = try_lock_gc_claims_or_absent_guard(repo)?;
            let active = claim_matches(snapshot.claims());
            local_claims_guard = Some(snapshot);
            active
        };
        if claim_active {
            if let Some(snapshot) = local_claims_guard.take() {
                snapshot.verify()?;
            }
            return Ok(RemoveRecoveryOutcome::AbortedPreserved {
                reason: RunLanePreservationReason::ActiveClaim,
                detail: format!(
                    "GC removal '{}' aborted because lane or retry owner holds an active durable path claim",
                    binding.name
                ),
            });
        }

        let mut operation = ManagedWorktreeOperation {
            kind: ManagedWorktreeOperationKind::Remove,
            relative_paths: false,
            phase: ManagedWorktreeOperationPhase::RemovePrepared,
            name: binding.name.clone(),
            root: binding.root.clone(),
            root_identity: binding.root_identity.clone(),
            path: binding.path.clone(),
            prepared_path_identity: Some(binding.path_identity.clone()),
            staging_root: None,
            staging_root_identity: None,
            staging_path: None,
            staged_path_identity: None,
            staged_metadata: None,
            branch: binding.branch.clone(),
            base_oid: binding.base_oid.clone(),
            branch_preexisting_oid: None,
            branch_ownership: if binding.branch_created_by_mars {
                ManagedBranchOwnership::CreatedByMars
            } else {
                ManagedBranchOwnership::Preexisting
            },
            owned_branch_oid: binding
                .branch_created_by_mars
                .then(|| binding.created_branch_oid.clone()),
            created_branch_ref_stamp: binding.created_branch_ref_stamp.clone(),
            created_branch_reflog_first_line: binding.created_branch_reflog_first_line.clone(),
            binding: Some(binding.clone()),
            delete_branch: false,
            force: true,
            expected_branch_oid: Some(expected_branch_oid.to_string()),
            gc_dirtiness_checksum: None,
            removal_safety: Some(ManagedRemovalSafety::GarbageCollection {
                dirtiness,
                target: target_snapshot,
            }),
            worktree_quarantine_path: Some(worktree_quarantine.clone()),
            worktree_quarantine_identity: None,
            metadata_quarantine_path: Some(metadata_quarantine.clone()),
            metadata_quarantine_identity: None,
        };
        registry
            .operations
            .insert(binding.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;

        ensure_removal_worktree_lock(repo, binding)?;
        let quarantine_result = quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            &binding.path_identity,
        );
        let worktree_quarantine_identity = if let Some(snapshot) = local_claims_guard.take() {
            finish_with_neutral_claim_lock_verification(quarantine_result, snapshot.verify())?
        } else {
            quarantine_result?
        };
        operation.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
        operation.worktree_quarantine_identity = Some(worktree_quarantine_identity.clone());
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;

        verify_metadata_binding_after_worktree_removal(&store.repository, binding)?;
        if let Some(detail) = inspect_worktree_metadata_private_state(&binding.metadata_dir)? {
            return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
        }
        ensure_removal_worktree_lock(repo, binding)?;
        let metadata_quarantine_identity = quarantine_bound_directory(
            &metadata_root,
            &binding.metadata_dir,
            &metadata_quarantine,
            &binding.metadata_dir_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataQuarantined;
        operation.metadata_quarantine_identity = Some(metadata_quarantine_identity.clone());
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(&lock, &mut registry)?;
        (
            operation,
            worktree_quarantine_identity,
            metadata_quarantine_identity,
        )
    };
    run_remove_off_lock_gap_hook();

    // Off-lock heavy I/O: post-quarantine inspection and recursive deletion of
    // both quarantined trees while `managed_worktrees.lock` is free.
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    if let Some(detail) = inspect_quarantined_worktree_nested_repositories(
        &binding.root,
        &worktree_quarantine,
        &worktree_quarantine_identity,
        true,
    )? {
        return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
    }
    if let Some(detail) = inspect_quarantined_metadata_private_state(
        &metadata_root,
        &metadata_quarantine,
        &metadata_quarantine_identity,
    )? {
        return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
    }
    remove_quarantined_bound_directory(
        &binding.root,
        &worktree_quarantine,
        &worktree_quarantine_identity,
    )?;
    remove_quarantined_bound_directory(
        &metadata_root,
        &metadata_quarantine,
        &metadata_quarantine_identity,
    )?;

    // Phase 2 (brief lock): revalidate exact operation/incarnation and commit
    // final record/operation retirement.
    let lock = store.lock()?;
    let mut registry = store.load(&lock)?;
    store.verify_removal_lease_current(&lock, removal_lease)?;
    if registry.operations.get(&quarantined_operation.name) != Some(&quarantined_operation) {
        bail!(
            "GC remove operation '{}' changed during off-lock quarantine deletion",
            quarantined_operation.name
        );
    }
    ensure_original_binding_absent(&binding.path, "worktree")?;
    ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
    if path_entry_exists(&worktree_quarantine)? || path_entry_exists(&metadata_quarantine)? {
        bail!(
            "GC remove operation '{}' quarantine directory reappeared before finalization",
            quarantined_operation.name
        );
    }
    registry.records.remove(&quarantined_operation.name);
    registry.operations.remove(&quarantined_operation.name);
    registry
        .target_quarantines
        .remove(&quarantined_operation.name);
    store.save(&lock, &mut registry)?;
    Ok(RemoveRecoveryOutcome::Completed)
}

fn recover_failed_create<T>(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
    error: anyhow::Error,
) -> Result<T> {
    recover_pending_operations_with_creation_cleanliness(
        repo, store, lock, registry, cleanliness,
    )
    .with_context(|| {
        format!(
            "worktree creation failed and its durable create operation could not be recovered: {error:#}"
        )
    })?;
    Err(error)
}

fn create_prepared_identity_current(
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &ManagedWorktreeRegistry,
    prepared: &ManagedWorktreeOperation,
    incarnation: &ManagedIncarnation,
) -> Result<bool> {
    let Some(current) = registry.operations.get(&prepared.name) else {
        return Ok(false);
    };
    if current != prepared {
        return Ok(false);
    }
    let current_incarnation = store.active_incarnation(lock, &prepared.name)?;
    Ok(current_incarnation.active
        && current_incarnation.generation == incarnation.generation
        && current_incarnation.nonce == incarnation.nonce)
}

fn recover_create_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    // Checkout holds this lease outside the registry flock. A busy lease means
    // that prepared operation is still owned; leave it untouched.
    // Admitted(None) keeps the legacy locked recovery with no create lease.
    let _create_recovery_lease = match store.admit_create_recovery(lock, &operation.name)? {
        CreateRecoveryAdmission::Busy => return Ok(()),
        CreateRecoveryAdmission::Admitted(lease) => lease,
    };
    let mut ctx = CreateRegistryContext::Borrowed { lock, registry };
    recover_create_operation_in(repo, store, &mut ctx, operation, cleanliness)
}

fn recover_owned_create_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    state: LockedCreateRegistry,
    owner: &ManagedWorktreeCreateLease,
    cleanliness: CreationCleanliness<'_>,
) -> Result<LockedCreateRegistry> {
    let name = owner.name.clone();
    let operation = state
        .registry
        .operations
        .get(&name)
        .cloned()
        .with_context(|| format!("owned create recovery has no operation for '{name}'"))?;
    if operation.name != name || operation.kind != ManagedWorktreeOperationKind::Create {
        bail!("owned create recovery lease '{name}' does not match its operation");
    }
    let incarnation = store.active_incarnation(&state.lock, &name)?;
    if !incarnation.active
        || incarnation.generation != owner.incarnation_generation
        || incarnation.nonce != owner.incarnation_nonce
    {
        bail!("owned create lease for '{name}' does not match the authenticated incarnation");
    }
    if !matches!(
        operation.phase,
        ManagedWorktreeOperationPhase::CreateStaged | ManagedWorktreeOperationPhase::CreateObserved
    ) {
        bail!("owned create recovery requires a staged or observed operation for '{name}'");
    }
    let mut ctx = CreateRegistryContext::Owned {
        state: Some(Box::new(state)),
        owner,
    };
    recover_create_operation_in(repo, store, &mut ctx, operation, cleanliness)?;
    match ctx {
        CreateRegistryContext::Owned { state, .. } => state
            .map(|state| *state)
            .context("owned create recovery lost its registry lock"),
        CreateRegistryContext::Borrowed { .. } => {
            bail!("owned create recovery lost its owned registry")
        }
    }
}

fn recover_create_operation_in(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    ctx: &mut CreateRegistryContext<'_>,
    mut operation: ManagedWorktreeOperation,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    if operation.relative_paths {
        crate::git_repository::verify_host_git_supports_relative_worktrees()?;
    }
    if ctx.is_owned()
        && !matches!(
            operation.phase,
            ManagedWorktreeOperationPhase::CreateStaged
                | ManagedWorktreeOperationPhase::CreateObserved
        )
    {
        bail!(
            "owned create recovery requires a staged or observed operation for '{}'",
            operation.name
        );
    }
    if operation.phase == ManagedWorktreeOperationPhase::CreateIntent {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity
            || root.direct_child(&operation.name)? != operation.path
        {
            bail!(
                "create intent '{}' root/path binding changed; refusing recovery",
                operation.name
            );
        }
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        if path_entry_exists(&metadata_dir)? {
            bail!(
                "create intent '{}' unexpectedly has Git metadata; refusing recovery",
                operation.name
            );
        }
        match (
            operation.branch_preexisting_oid.as_deref(),
            local_branch_oid(repo, &operation.branch)?,
        ) {
            (Some(expected), Some(observed))
                if Oid::from_str(expected)
                    .context("create intent has malformed pre-existing branch OID")?
                    == observed => {}
            (Some(_), _) => bail!(
                "pre-existing branch '{}' changed during create-intent recovery",
                operation.branch
            ),
            (None, None) => {}
            (None, Some(_)) => bail!(
                "create intent '{}' unexpectedly created branch '{}' before reservation was durable",
                operation.name,
                operation.branch
            ),
        }
        if let Some(staging_root_path) = operation.staging_root.as_ref() {
            if staging_root_path.parent() != Some(root.path()) {
                bail!("create intent staging root escaped its managed root");
            }
            if let Some(staging_path) = operation.staging_path.as_ref() {
                if staging_path.parent() != Some(staging_root_path.as_path())
                    || staging_path.file_name() != Some(OsStr::new(&operation.name))
                {
                    bail!("create intent staging path binding is inconsistent");
                }
            }
            if path_entry_exists(staging_root_path)? {
                bail!(
                    "create intent '{}' found an unbound staging directory with no persisted child identity; preserving it for manual recovery",
                    operation.name
                );
            }
        }
        if path_entry_exists(&operation.path)? {
            bail!(
                "create intent '{}' found an unbound target directory with no persisted child identity; preserving it for manual recovery",
                operation.name
            );
        }
        ctx.registry_mut()?.operations.remove(&operation.name);
        ctx.save_registry(store)?;
        return Ok(());
    }

    if !matches!(
        operation.phase,
        ManagedWorktreeOperationPhase::CreatePrepared
            | ManagedWorktreeOperationPhase::CreateStaged
            | ManagedWorktreeOperationPhase::CreateObserved
    ) {
        bail!(
            "create operation '{}' has invalid phase {:?}",
            operation.name,
            operation.phase
        );
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreatePrepared {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!(
                "create operation '{}' root identity changed; refusing recovery",
                operation.name
            );
        }
        if root.direct_child(&operation.name)? != operation.path {
            bail!(
                "create operation '{}' path binding is inconsistent",
                operation.name
            );
        }
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        let metadata_exists = path_entry_exists(&metadata_dir)?;
        let final_path_exists = path_entry_exists(&operation.path)?;
        let prepared_identity = operation.prepared_path_identity.as_ref().with_context(|| {
            format!(
                "create operation '{}' has no prepared directory identity",
                operation.name
            )
        })?;
        let (staging_root, staging_path, staging_root_identity) =
            open_operation_staging_root(&root, &operation)?;
        let staging_path_exists = path_entry_exists(&staging_path)?;

        if !metadata_exists {
            if staging_path_exists {
                bail!(
                    "create operation '{}' left an unbound staging child with no persisted identity; preserving it for manual recovery",
                    operation.name
                );
            }
            // Validate reservation and clean up the MARS-owned branch BEFORE
            // removing `final_path` or `staging_root`, so a branch-preservation
            // rejection leaves the staging directory intact for a later retry.
            let verified_reservation = if final_path_exists {
                let reserved = root.bind_existing_direct_child_directory(&operation.name)?;
                if reserved.identity() != prepared_identity || !reserved.is_empty()? {
                    bail!(
                        "create operation '{}' left a changed or non-empty unbound path; preserving it for manual recovery",
                        operation.name
                    );
                }
                Some(reserved)
            } else {
                None
            };
            cleanup_create_branch_if_owned(repo, &operation)?;
            if let Some(reserved) = verified_reservation {
                record_pre_worktree_bypass(
                    &operation.name,
                    "delete_empty_pre_worktree_reservation_recovery",
                    reserved.path(),
                );
                drop(reserved);
                remove_empty_direct_child_directory_under_lock(
                    &root,
                    &store.state_root,
                    ctx.lock_ref()?,
                    &operation.name,
                    prepared_identity,
                )?;
            }
            remove_staging_root_if_empty(
                &root,
                &store.state_root,
                ctx.lock_ref()?,
                staging_root,
                &staging_root_identity,
                &operation.name,
            )?;
            ctx.registry_mut()?.operations.remove(&operation.name);
            ctx.save_registry(store)?;
            return Ok(());
        }
        if !staging_path_exists {
            bail!(
                "create operation '{}' has Git metadata but no staged worktree path; refusing automatic recovery",
                operation.name
            );
        }
        if !final_path_exists
            || root
                .bind_existing_direct_child_directory(&operation.name)?
                .identity()
                != prepared_identity
        {
            bail!(
                "create operation '{}' final reservation identity changed before recovery",
                operation.name
            );
        }
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let _branch_guard = lock_branch_reference(repo, &operation.branch)?;
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        if let CreationCleanliness::Snapshot(snapshot) = cleanliness {
            base_snapshot::verify_snapshot_ref(repo, &snapshot.ref_name, snapshot.commit_oid()?)?;
        }
        verify_worktree_clean_at(
            &staging_path,
            &operation.branch,
            expected_branch_oid,
            cleanliness,
            Some(staging_root.path()),
        )?;
        let staged = staging_root.bind_existing_managed_direct_child_directory(&operation.name)?;
        let staged_metadata = capture_staged_worktree_metadata(
            &store.repository,
            &operation.name,
            &operation.branch,
            &staging_path,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::CreateStaged;
        operation.staged_path_identity = Some(staged.identity().clone());
        operation.staged_metadata = Some(staged_metadata);
        ctx.registry_mut()?
            .operations
            .insert(operation.name.clone(), operation.clone());
        ctx.save_registry(store)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreateStaged {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!(
                "create-staged root identity changed for '{}'",
                operation.name
            );
        }
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let mut branch_guard = Some(lock_branch_reference(repo, &operation.branch)?);
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        let prepared_identity = operation
            .prepared_path_identity
            .as_ref()
            .context("create-staged operation lacks final reservation identity")?;
        let staged_identity = operation
            .staged_path_identity
            .as_ref()
            .context("create-staged operation lacks staged worktree identity")?;
        let (staging_root, staging_path, _staging_root_identity) =
            open_operation_staging_root(&root, &operation)?;
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        if !path_entry_exists(&metadata_dir)? {
            bail!(
                "create-staged operation '{}' lost Git metadata",
                operation.name
            );
        }
        let staged_metadata = operation
            .staged_metadata
            .as_ref()
            .context("create-staged operation lacks staged metadata identity")?;
        let worktree_git_file = staging_path.join(".git");
        let metadata_gitdir_file = metadata_dir.join("gitdir");
        let staging_exists = path_entry_exists(&staging_path)?;
        let current_worktree_path = if staging_exists {
            staging_path.as_path()
        } else {
            operation.path.as_path()
        };
        let original_gitdir_identity = verify_staged_worktree_metadata(
            staged_metadata,
            &store.repository,
            &operation.branch,
            current_worktree_path,
            Some(staging_path.as_path()),
            operation.relative_paths && !staging_exists,
        )?;
        if !original_gitdir_identity {
            if staging_exists {
                bail!("staged gitdir metadata changed before the final directory rename");
            }
            verify_gitdir_backlinks(
                &operation.path.join(".git"),
                &metadata_dir,
                &metadata_gitdir_file,
                &operation.path,
            )?;
        }
        if staging_exists {
            let final_reserved = root.bind_existing_direct_child_directory(&operation.name)?;
            if final_reserved.identity() != prepared_identity {
                bail!("final worktree reservation changed before staged rename");
            }
            let staged =
                staging_root.bind_existing_managed_direct_child_directory(&operation.name)?;
            if staged.identity() != staged_identity {
                bail!("staged worktree identity changed before final rename");
            }
            verify_gitdir_backlinks(
                &worktree_git_file,
                &metadata_dir,
                &metadata_gitdir_file,
                &staging_path,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(RelativeLinkPublicationPoint::BeforeFinalRename)?;
            record_pre_worktree_bypass(
                &operation.name,
                "replace_empty_pre_worktree_reservation_with_staged_worktree",
                final_reserved.path(),
            );
            let moved_identity =
                replace_reserved_directory_from(&root, final_reserved, &staging_root, staged)?;
            if &moved_identity != staged_identity {
                bail!("staged worktree identity changed during final rename");
            }
            #[cfg(test)]
            interrupt_relative_link_publication(RelativeLinkPublicationPoint::AfterFinalRename)?;
        } else {
            let final_worktree =
                root.bind_existing_managed_direct_child_directory(&operation.name)?;
            if final_worktree.identity() != staged_identity {
                bail!("neither staging nor final path matches the staged worktree identity");
            }
        }

        let metadata_root = SafeRoot::open_existing(&metadata_dir)?;
        if operation.relative_paths {
            let worktree_root = SafeRoot::open_existing(&operation.path)?;
            if worktree_root.path() != operation.path
                || worktree_root.identity() != staged_identity
                || metadata_root.path() != staged_metadata.metadata_dir
                || metadata_root.identity() != &staged_metadata.metadata_dir_identity
            {
                bail!("relative worktree publication directory binding changed");
            }
            verify_relative_worktree_common_dir(&metadata_dir, &store.repository)?;
            let worktree_rel =
                relative_links::compute_relative_git_path(&operation.path, &metadata_dir)?;
            let metadata_rel = relative_links::compute_relative_git_path(
                &metadata_dir,
                &operation.path.join(".git"),
            )?;
            AtomicStateWriter::write_direct(
                &worktree_root,
                ".git",
                &relative_links::format_worktree_git_file(&worktree_rel)?,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(
                RelativeLinkPublicationPoint::AfterWorktreeGitRewrite,
            )?;
            AtomicStateWriter::write_direct(
                &metadata_root,
                "gitdir",
                &relative_links::format_metadata_gitdir_file(&metadata_rel)?,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(
                RelativeLinkPublicationPoint::AfterMetadataGitdirRewrite,
            )?;
            verify_exact_relative_link(&operation.path.join(".git"), true, &worktree_rel)?;
            verify_exact_relative_link(&metadata_gitdir_file, false, &metadata_rel)?;
            verify_relative_worktree_common_dir(&metadata_dir, &store.repository)?;
            worktree_root.verify()?;
            metadata_root.verify()?;
        } else {
            let backlink = gitdir_backlink_bytes(&operation.path.join(".git"))?;
            AtomicStateWriter::write_direct(&metadata_root, "gitdir", &backlink)?;
        }
        verify_gitdir_backlinks(
            &operation.path.join(".git"),
            &metadata_dir,
            &metadata_gitdir_file,
            &operation.path,
        )?;
        let staged_name = operation.name.clone();
        let staged_record = ctx.registry_mut()?.records.get(&staged_name).cloned();
        branch_guard = ctx.scan_create_cleanliness(
            repo,
            store,
            CreateCleanScan {
                phase: CreateCleanlinessGapPhase::Operation(operation.phase),
                checkpoint: CreateCheckpoint::Operation {
                    expected_operation: Box::new(operation.clone()),
                    expected_record: staged_record,
                },
                path: operation.path.clone(),
                branch: operation.branch.clone(),
                oid: expected_branch_oid,
            },
            cleanliness,
            branch_guard,
        )?;
        verify_local_branch_oid(repo, &operation.branch, expected_branch_oid)?;
        let base_oid =
            Oid::from_str(&operation.base_oid).context("create operation base OID is malformed")?;
        let mut binding = capture_managed_worktree_binding(
            repo,
            &store.repository,
            &root,
            &operation.name,
            &operation.branch,
            operation.branch_ownership == ManagedBranchOwnership::CreatedByMars,
            base_oid,
            expected_branch_oid,
            operation.created_branch_ref_stamp.clone(),
            operation.created_branch_reflog_first_line.clone(),
        )?;
        binding.created_at_unix_nanos = Some(unix_now_nanos()?);
        operation.phase = ManagedWorktreeOperationPhase::CreateObserved;
        operation.binding = Some(binding);
        ctx.registry_mut()?
            .operations
            .insert(operation.name.clone(), operation.clone());
        ctx.save_registry(store)?;
        drop(branch_guard);
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreateObserved {
        ctx.verify_registry(store)?;
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let mut branch_guard = Some(lock_branch_reference(repo, &operation.branch)?);
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        let observed_name = operation.name.clone();
        let observed_record = ctx.registry_mut()?.records.get(&observed_name).cloned();
        branch_guard = ctx.scan_create_cleanliness(
            repo,
            store,
            CreateCleanScan {
                phase: CreateCleanlinessGapPhase::Operation(operation.phase),
                checkpoint: CreateCheckpoint::Operation {
                    expected_operation: Box::new(operation.clone()),
                    expected_record: observed_record,
                },
                path: operation.path.clone(),
                branch: operation.branch.clone(),
                oid: expected_branch_oid,
            },
            cleanliness,
            branch_guard,
        )?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!("create-observed root identity changed before finalization");
        }
        let base_oid =
            Oid::from_str(&operation.base_oid).context("create operation base OID is malformed")?;
        let binding = operation.binding.clone().with_context(|| {
            format!(
                "create operation '{}' reached observed phase without a binding",
                operation.name
            )
        })?;
        let mut observed_binding = capture_managed_worktree_binding(
            repo,
            &store.repository,
            &root,
            &operation.name,
            &operation.branch,
            operation.branch_ownership == ManagedBranchOwnership::CreatedByMars,
            base_oid,
            expected_branch_oid,
            operation.created_branch_ref_stamp.clone(),
            operation.created_branch_reflog_first_line.clone(),
        )?;
        observed_binding.created_at_unix_nanos = binding.created_at_unix_nanos;
        if binding != observed_binding {
            bail!(
                "create operation '{}' binding changed before finalization",
                operation.name
            );
        }
        if let (Some(staging_root_path), Some(staging_root_identity)) = (
            operation.staging_root.as_ref(),
            operation.staging_root_identity.as_ref(),
        ) {
            if path_entry_exists(staging_root_path)? {
                let staging_root = SafeRoot::open_existing(staging_root_path)?;
                if staging_root.identity() != staging_root_identity {
                    bail!("create-observed staging root identity changed before cleanup");
                }
                remove_staging_root_if_empty(
                    &root,
                    &store.state_root,
                    ctx.lock_ref()?,
                    staging_root,
                    staging_root_identity,
                    &operation.name,
                )?;
            }
        }
        if let Some(existing) = ctx.registry_mut()?.records.get(&operation.name) {
            if existing != &binding {
                bail!(
                    "create operation '{}' conflicts with a different finalized binding",
                    operation.name
                );
            }
        } else {
            ctx.registry_mut()?
                .records
                .insert(operation.name.clone(), binding);
        }
        let observed_name = operation.name.clone();
        ctx.registry_mut()?.operations.remove(&observed_name);
        ctx.save_registry(store)?;
        drop(branch_guard);
        complete_creation_lock_in(repo, store, ctx, &observed_name, cleanliness)?;
        return Ok(());
    }

    bail!(
        "create operation '{}' did not reach its observed phase",
        operation.name
    )
}

fn open_operation_staging_root(
    root: &SafeRoot,
    operation: &ManagedWorktreeOperation,
) -> Result<(SafeRoot, PathBuf, FileIdentity)> {
    let staging_root_path = operation
        .staging_root
        .as_ref()
        .context("create operation lacks a staging root")?;
    let staging_root_identity = operation
        .staging_root_identity
        .as_ref()
        .context("create operation lacks a staging root identity")?;
    if staging_root_path.parent() != Some(root.path()) {
        bail!("create operation staging root escaped its managed root");
    }
    let staging_root = SafeRoot::open_existing(staging_root_path)?;
    if staging_root.identity() != staging_root_identity {
        bail!("create operation staging root identity changed");
    }
    let staging_path = operation
        .staging_path
        .clone()
        .context("create operation lacks a staging path")?;
    if staging_path.parent() != Some(staging_root.path())
        || staging_path.file_name() != Some(OsStr::new(&operation.name))
    {
        bail!("create operation staging path binding is inconsistent");
    }
    Ok((staging_root, staging_path, staging_root_identity.clone()))
}

fn remove_staging_root_if_empty(
    managed_root: &SafeRoot,
    lock_root: &SafeRoot,
    lock: &BoundStateLock,
    staging_root: SafeRoot,
    expected: &FileIdentity,
    actor: &str,
) -> Result<()> {
    if !staging_root.is_empty()? {
        bail!(
            "staging root is not empty after worktree recovery: {}",
            staging_root.path().display()
        );
    }
    let name = staging_root
        .path()
        .file_name()
        .context("staging root has no final component")?
        .to_os_string();
    record_pre_worktree_bypass(
        actor,
        "delete_empty_pre_worktree_staging_recovery_or_finalize",
        staging_root.path(),
    );
    drop(staging_root);
    remove_empty_direct_child_directory_under_lock(managed_root, lock_root, lock, &name, expected)
}

fn record_pre_worktree_bypass(actor: &str, operation: &str, path: &Path) {
    tracing::warn!(
        actor,
        operation,
        target = %path.display(),
        process_attribution = "not_process_observable",
        "machine-global cleanup bypass"
    );
}

#[cfg(unix)]
fn gitdir_backlink_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        bail!("Git metadata backlink path contains a newline");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(not(unix))]
fn gitdir_backlink_bytes(path: &Path) -> Result<Vec<u8>> {
    let _ = path;
    bail!("byte-exact Git metadata backlink writes are unsupported on this platform")
}

fn lock_branch_reference<'repo>(
    repo: &'repo Repository,
    branch: &str,
) -> Result<Transaction<'repo>> {
    validate_branch_name(branch)?;
    let reference_name = format!("refs/heads/{branch}");
    let mut transaction = repo
        .transaction()
        .context("failed to start Git reference transaction")?;
    transaction
        .lock_ref(&reference_name)
        .with_context(|| format!("failed to lock branch '{branch}' during worktree creation"))?;
    Ok(transaction)
}

fn expected_create_branch_oid(operation: &ManagedWorktreeOperation) -> Result<Oid> {
    match operation.branch_ownership {
        ManagedBranchOwnership::Unknown => {
            bail!("create operation branch ownership is unknown; refusing finalization")
        }
        ManagedBranchOwnership::CreatedByMars => {
            let expected = operation
                .owned_branch_oid
                .as_deref()
                .map(Oid::from_str)
                .transpose()
                .context("create operation owned branch OID is malformed")?
                .context("create operation lacks its owned branch OID")?;
            let base = Oid::from_str(&operation.base_oid)
                .context("create operation base OID is malformed")?;
            if expected != base {
                bail!("MARS-created branch did not remain at its requested base OID");
            }
            Ok(expected)
        }
        ManagedBranchOwnership::Preexisting => operation
            .branch_preexisting_oid
            .as_deref()
            .map(Oid::from_str)
            .transpose()
            .context("create operation has malformed pre-existing branch OID")?
            .context("create operation lacks its pre-existing branch OID"),
    }
}

fn verify_local_branch_oid(repo: &Repository, branch: &str, expected: Oid) -> Result<Oid> {
    let current = local_branch_oid(repo, branch)?
        .with_context(|| format!("create operation has no local branch '{branch}'"))?;
    if current != expected {
        bail!(
            "branch '{branch}' changed during worktree creation: expected {expected}, observed {current}"
        );
    }
    Ok(current)
}

fn verify_create_branch_exact(
    repo: &Repository,
    operation: &ManagedWorktreeOperation,
) -> Result<Oid> {
    let expected = expected_create_branch_oid(operation)?;
    let observed = verify_local_branch_oid(repo, &operation.branch, expected)?;
    if operation.branch_ownership == ManagedBranchOwnership::CreatedByMars {
        if let Some(expected_stamp) = operation.created_branch_ref_stamp.as_ref() {
            let current_stamp = capture_loose_branch_ref_stamp(repo, &operation.branch)?;
            if current_stamp.as_ref() != Some(expected_stamp) {
                bail!(
                    "MARS-created branch '{}' loose ref stamp changed during worktree creation",
                    operation.branch
                );
            }
        }
        if let Some(expected_line) = operation.created_branch_reflog_first_line.as_deref() {
            let last_line = read_branch_reflog_lines_bounded(repo, &operation.branch)?
                .and_then(|lines| lines.into_iter().last());
            if last_line.as_deref() != Some(expected_line) {
                bail!(
                    "MARS-created branch '{}' reflog creation entry changed during worktree creation",
                    operation.branch
                );
            }
        }
    }
    Ok(observed)
}

fn ensure_creation_worktree_locked(repo: &Repository, name: &str) -> Result<()> {
    let worktree = repo
        .find_worktree(name)
        .with_context(|| format!("failed to find in-progress worktree '{name}'"))?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect creation lock for worktree '{name}'"))?
    {
        WorktreeLockStatus::Locked(_) => Ok(()),
        WorktreeLockStatus::Unlocked => {
            bail!("in-progress worktree '{name}' lost its Git creation lock")
        }
    }
}

fn verify_worktree_clean_at(
    path: &Path,
    branch: &str,
    expected: Oid,
    cleanliness: CreationCleanliness<'_>,
    staging_root: Option<&Path>,
) -> Result<()> {
    let worktree_repo = crate::git_repository::open(path)
        .with_context(|| format!("failed to open created worktree {}", path.display()))?;
    let expected_reference = format!("refs/heads/{branch}");
    let verify_head = || -> Result<()> {
        let head = worktree_repo
            .head()
            .context("failed to inspect created worktree HEAD")?;
        let head_name = head
            .name()
            .context("created worktree HEAD name is not valid UTF-8")?;
        if !head.is_branch() || head_name != expected_reference {
            bail!("created worktree HEAD is not bound to '{expected_reference}'");
        }
        let observed = head
            .target()
            .context("created worktree HEAD has no direct target")?;
        if observed != expected {
            bail!(
                "created worktree HEAD changed during finalization: expected {expected}, observed {observed}"
            );
        }
        Ok(())
    };
    verify_head()?;
    cleanliness
        .require_clean_related_worktree(path, staging_root)
        .context("created worktree is not clean at its persisted branch OID")?;

    let mut index = worktree_repo
        .index()
        .context("failed to open created worktree index")?;
    if index.len() > MAX_WORKTREE_STATUS_ENTRIES {
        bail!(
            "created worktree index has {} entries, exceeding its limit of {MAX_WORKTREE_STATUS_ENTRIES}",
            index.len()
        );
    }
    let index_tree = index
        .write_tree()
        .context("failed to materialize created worktree index tree")?;
    let expected_tree = worktree_repo
        .find_commit(expected)
        .context("failed to find created worktree commit")?
        .tree_id();
    if index_tree != expected_tree {
        bail!("created worktree index does not match its persisted branch OID");
    }

    verify_head()
}

fn complete_creation_lock(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    name: &str,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let mut ctx = CreateRegistryContext::Borrowed { lock, registry };
    complete_creation_lock_in(repo, store, &mut ctx, name, cleanliness)
}

fn complete_creation_lock_in(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    ctx: &mut CreateRegistryContext<'_>,
    name: &str,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    ctx.verify_registry(store)?;
    let binding = ctx
        .registry_mut()?
        .records
        .get(name)
        .cloned()
        .with_context(|| format!("creation lock binding disappeared for '{name}'"))?;
    if !binding.creation_lock_pending {
        return Ok(());
    }
    let branch = binding.branch.clone();
    let verified = verify_managed_worktree_binding(repo, &store.repository, &binding, false)?;
    let expected = Oid::from_str(&binding.created_branch_oid)
        .context("managed creation-lock branch OID is malformed")?;
    let mut branch_guard = Some(lock_branch_reference(repo, &branch)?);
    verify_local_branch_oid(repo, &branch, expected)?;
    branch_guard = ctx.scan_create_cleanliness(
        repo,
        store,
        CreateCleanScan {
            phase: CreateCleanlinessGapPhase::PendingCreationLock,
            checkpoint: CreateCheckpoint::PendingLock {
                expected_binding: binding,
            },
            path: verified.path,
            branch,
            oid: expected,
        },
        cleanliness,
        branch_guard,
    )?;
    let worktree = repo
        .find_worktree(name)
        .with_context(|| format!("failed to find finalized worktree '{name}'"))?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect finalized worktree lock for '{name}'"))?
    {
        WorktreeLockStatus::Locked(_) => worktree
            .unlock()
            .with_context(|| format!("failed to release creation lock for worktree '{name}'"))?,
        WorktreeLockStatus::Unlocked => {}
    }
    ctx.registry_mut()?
        .records
        .get_mut(name)
        .context("creation lock binding disappeared before completion")?
        .creation_lock_pending = false;
    ctx.save_registry(store)?;
    drop(branch_guard);
    Ok(())
}

fn reconcile_creation_locks(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let names = registry
        .records
        .iter()
        .filter(|(_, binding)| binding.creation_lock_pending)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        match store.admit_create_recovery(lock, &name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(lease) => {
                let _lease = lease;
                complete_creation_lock(repo, store, lock, registry, &name, cleanliness)?;
            }
        }
    }
    Ok(())
}

fn ensure_gc_target_snapshot_matches(
    operation_name: &str,
    expected: &ManagedGcTargetSnapshot,
    current: Option<&WorktreeGcTarget>,
) -> Result<()> {
    match (expected, current) {
        (ManagedGcTargetSnapshot::Absent, None) => Ok(()),
        (ManagedGcTargetSnapshot::Present { identity }, Some(target))
            if identity == &target.identity =>
        {
            Ok(())
        }
        (ManagedGcTargetSnapshot::Absent, Some(_)) => bail!(
            "pending GC removal '{}' target changed from absent to present before quarantine",
            operation_name
        ),
        (ManagedGcTargetSnapshot::Present { .. }, None) => bail!(
            "pending GC removal '{}' target changed from present to absent before quarantine",
            operation_name
        ),
        (ManagedGcTargetSnapshot::Present { .. }, Some(_)) => bail!(
            "pending GC removal '{}' target filesystem identity changed before quarantine",
            operation_name
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn abort_prepared_run_retirement(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    binding: &ManagedWorktreeBinding,
    worktree_quarantine: &Path,
    prepared_quarantine: bool,
    preserved: (RunLanePreservationReason, String),
) -> Result<RemoveRecoveryOutcome> {
    let (reason, detail) = preserved;
    if prepared_quarantine {
        remove_quarantined_bound_directory(
            &binding.root,
            worktree_quarantine,
            &binding.path_identity,
        )?;
    }
    unlock_verified_removal_worktree_lock(repo, binding)?;
    store.verify_authenticated_registry(lock, registry)?;
    registry.operations.remove(&binding.name);
    store.save(lock, registry)?;
    Ok(RemoveRecoveryOutcome::AbortedPreserved { reason, detail })
}

#[allow(clippy::too_many_arguments)]
fn recover_remove_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    mut operation: ManagedWorktreeOperation,
    held_claims: Option<&LockedClaimsSnapshot>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
    defer_gc_preservation: bool,
) -> Result<RemoveRecoveryOutcome> {
    let binding = operation.binding.clone().with_context(|| {
        format!(
            "remove operation '{}' has no create-time binding",
            operation.name
        )
    })?;
    if operation.removal_safety.is_none() {
        bail!(
            "legacy pending removal '{}' has ambiguous safety state in phase {}; rerun explicit remove --force to reauthorize it",
            operation.name,
            managed_operation_phase_label(operation.phase)
        );
    }
    let expected_branch_oid = operation
        .expected_branch_oid
        .as_deref()
        .map(Oid::from_str)
        .transpose()
        .context("remove operation has malformed expected branch OID")?;
    if operation.delete_branch && !binding.branch_created_by_mars {
        bail!(
            "remove operation '{}' cannot delete a branch that predates MARS",
            operation.name
        );
    }

    if operation.phase == ManagedWorktreeOperationPhase::RemovePrepared {
        store.verify_authenticated_registry(lock, registry)?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let path_exists = path_entry_exists(&binding.path)?;
        let quarantine_exists = path_entry_exists(&worktree_quarantine)?;
        let prepared_quarantine = path_exists
            && quarantine_exists
            && prepared_bound_directory_quarantine(
                &binding.root,
                &binding.path,
                &worktree_quarantine,
                &binding.path_identity,
            )?;
        if path_exists == quarantine_exists && !prepared_quarantine {
            bail!(
                "remove operation '{}' requires exactly one of its worktree source and quarantine to exist",
                operation.name
            );
        }
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        if !metadata_exists || metadata_quarantine_exists {
            bail!(
                "remove operation '{}' metadata state is inconsistent before worktree quarantine",
                operation.name
            );
        }
        let mut _recovery_claims_guard: Option<LockedClaimsSnapshot> = None;
        if let Some(ManagedRemovalSafety::RunRetirement {
            target,
            eligibility,
            claim_owner_agent_id,
            ..
        }) = operation.removal_safety.clone()
        {
            // Only when the source worktree is still intact at `binding.path`
            // (and quarantine is absent or a prepared-but-empty container) may
            // we safely abort `RemovePrepared` on changed eligibility/safety.
            // If `!path_exists`, the physical move to quarantine already
            // happened (direct or container-backed payload) so we must NOT
            // clear `RemovePrepared`; we continue quarantine recovery and
            // enforce branch eligibility fail-closed before `BranchDeleted`.
            if path_exists {
                let verified = verify_managed_worktree_binding(
                    repo,
                    &store.repository,
                    &binding,
                    operation.delete_branch,
                )?;
                if let Some(foreign_reason) = inspect_foreign_worktree_lock(repo, &binding)? {
                    let outcome = abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::ForeignWorktreeLock,
                            foreign_reason,
                        ),
                    );
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        return finish_with_neutral_claim_lock_verification(
                            outcome,
                            snapshot.verify(),
                        );
                    }
                    return outcome;
                }
                if let Err(checkout_error) = ensure_branch_not_checked_out_elsewhere(
                    repo,
                    &binding.branch,
                    Some(&binding.name),
                    "managed run lane retirement",
                ) {
                    let outcome = abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::BranchCheckedOutElsewhere,
                            checkout_error.to_string(),
                        ),
                    );
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        return finish_with_neutral_claim_lock_verification(
                            outcome,
                            snapshot.verify(),
                        );
                    }
                    return outcome;
                }
                let current_target = gc_target_if_present(&verified.path)?;
                if let Err(error) = ensure_gc_target_snapshot_matches(
                    &operation.name,
                    &target,
                    current_target.as_ref(),
                ) {
                    let outcome = abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::TargetLiveOrUnknown,
                            error.to_string(),
                        ),
                    );
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        return finish_with_neutral_claim_lock_verification(
                            outcome,
                            snapshot.verify(),
                        );
                    }
                    return outcome;
                }
                if let Some(target) = current_target.as_ref() {
                    match target_liveness(target) {
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Clear => {}
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Live(evidence) => {
                            let outcome = abort_prepared_run_retirement(
                                repo,
                                store,
                                lock,
                                registry,
                                &binding,
                                &worktree_quarantine,
                                prepared_quarantine,
                                (
                                    RunLanePreservationReason::TargetLiveOrUnknown,
                                    format!(
                                        "pending run retirement '{}' target became live before quarantine: {}",
                                        operation.name,
                                        serde_json::to_string(&evidence)
                                            .context("failed to encode target liveness evidence")?
                                    ),
                                ),
                            );
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                return finish_with_neutral_claim_lock_verification(
                                    outcome,
                                    snapshot.verify(),
                                );
                            }
                            return outcome;
                        }
                        WorktreeTargetLiveness::Unknown(evidence) => {
                            let outcome = abort_prepared_run_retirement(
                                repo,
                                store,
                                lock,
                                registry,
                                &binding,
                                &worktree_quarantine,
                                prepared_quarantine,
                                (
                                    RunLanePreservationReason::TargetLiveOrUnknown,
                                    format!(
                                        "pending run retirement '{}' target liveness became unknown before quarantine: {}",
                                        operation.name,
                                        serde_json::to_string(&evidence)
                                            .context("failed to encode target liveness evidence")?
                                    ),
                                ),
                            );
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                return finish_with_neutral_claim_lock_verification(
                                    outcome,
                                    snapshot.verify(),
                                );
                            }
                            return outcome;
                        }
                    }
                }
                match gc_worktree_dirtiness(&verified.path)? {
                    WorktreeGcDirtiness::Clean => {}
                    WorktreeGcDirtiness::TrackedDirty(_)
                    | WorktreeGcDirtiness::UntrackedOnly(_) => {
                        let outcome = abort_prepared_run_retirement(
                            repo,
                            store,
                            lock,
                            registry,
                            &binding,
                            &worktree_quarantine,
                            prepared_quarantine,
                            (
                                RunLanePreservationReason::DirtyWorktree,
                                "managed worktree became dirty before quarantine".to_string(),
                            ),
                        );
                        if let Some(snapshot) = _recovery_claims_guard.take() {
                            return finish_with_neutral_claim_lock_verification(
                                outcome,
                                snapshot.verify(),
                            );
                        }
                        return outcome;
                    }
                }
                if let Some(submodule_detail) = inspect_nested_repositories_and_submodules(
                    &verified.path,
                    &binding.metadata_dir,
                )? {
                    let outcome = abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::PopulatedSubmodule,
                            submodule_detail,
                        ),
                    );
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        return finish_with_neutral_claim_lock_verification(
                            outcome,
                            snapshot.verify(),
                        );
                    }
                    return outcome;
                }
                let integration_ref = match &eligibility {
                    RunRetirementBranchEligibility::ZeroCommit { .. } => None,
                    RunRetirementBranchEligibility::MergedInto { integration_ref } => {
                        Some(integration_ref.as_str())
                    }
                };
                match evaluate_run_retirement_branch_eligibility(repo, &binding, integration_ref)? {
                    RunRetirementEligibilityCheck::Eligible { branch_oid, .. }
                        if Some(branch_oid) == expected_branch_oid =>
                    {
                        if let Err(ownership_error) = verify_created_branch_ownership_continuity(
                            repo,
                            &binding,
                            branch_oid,
                            "managed run lane retirement",
                        ) {
                            let outcome = abort_prepared_run_retirement(
                                repo,
                                store,
                                lock,
                                registry,
                                &binding,
                                &worktree_quarantine,
                                prepared_quarantine,
                                (
                                    RunLanePreservationReason::BranchNotOwnedByMars,
                                    ownership_error.to_string(),
                                ),
                            );
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                return finish_with_neutral_claim_lock_verification(
                                    outcome,
                                    snapshot.verify(),
                                );
                            }
                            return outcome;
                        }
                    }
                    RunRetirementEligibilityCheck::Eligible { branch_oid, .. } => {
                        let outcome = abort_prepared_run_retirement(
                            repo,
                            store,
                            lock,
                            registry,
                            &binding,
                            &worktree_quarantine,
                            prepared_quarantine,
                            (
                                RunLanePreservationReason::BranchTipMoved,
                                format!(
                                    "managed branch '{}' moved to {branch_oid} before quarantine",
                                    binding.branch
                                ),
                            ),
                        );
                        if let Some(snapshot) = _recovery_claims_guard.take() {
                            return finish_with_neutral_claim_lock_verification(
                                outcome,
                                snapshot.verify(),
                            );
                        }
                        return outcome;
                    }
                    RunRetirementEligibilityCheck::Ineligible { reason, detail } => {
                        let outcome = abort_prepared_run_retirement(
                            repo,
                            store,
                            lock,
                            registry,
                            &binding,
                            &worktree_quarantine,
                            prepared_quarantine,
                            (reason, detail),
                        );
                        if let Some(snapshot) = _recovery_claims_guard.take() {
                            return finish_with_neutral_claim_lock_verification(
                                outcome,
                                snapshot.verify(),
                            );
                        }
                        return outcome;
                    }
                }
                // Re-check target snapshot and process liveness AFTER slow Git
                // status, nested-repository, and branch eligibility scans so a
                // build that created or began using `target/` during the scans
                // cannot be deleted.
                let current_target = gc_target_if_present(&verified.path)?;
                if let Err(error) = ensure_gc_target_snapshot_matches(
                    &operation.name,
                    &target,
                    current_target.as_ref(),
                ) {
                    let outcome = abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::TargetLiveOrUnknown,
                            error.to_string(),
                        ),
                    );
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        return finish_with_neutral_claim_lock_verification(
                            outcome,
                            snapshot.verify(),
                        );
                    }
                    return outcome;
                }
                if let Some(target_dir) = current_target.as_ref() {
                    match target_liveness(target_dir) {
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Clear => {}
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Live(evidence) => {
                            let outcome = abort_prepared_run_retirement(
                                repo,
                                store,
                                lock,
                                registry,
                                &binding,
                                &worktree_quarantine,
                                prepared_quarantine,
                                (
                                    RunLanePreservationReason::TargetLiveOrUnknown,
                                    format!(
                                        "pending run retirement '{}' target became live after scans: {}",
                                        operation.name,
                                        serde_json::to_string(&evidence)
                                            .context("failed to encode target liveness evidence")?
                                    ),
                                ),
                            );
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                return finish_with_neutral_claim_lock_verification(
                                    outcome,
                                    snapshot.verify(),
                                );
                            }
                            return outcome;
                        }
                        WorktreeTargetLiveness::Unknown(evidence) => {
                            let outcome = abort_prepared_run_retirement(
                                repo,
                                store,
                                lock,
                                registry,
                                &binding,
                                &worktree_quarantine,
                                prepared_quarantine,
                                (
                                    RunLanePreservationReason::TargetLiveOrUnknown,
                                    format!(
                                        "pending run retirement '{}' target liveness became unknown after scans: {}",
                                        operation.name,
                                        serde_json::to_string(&evidence)
                                            .context("failed to encode target liveness evidence")?
                                    ),
                                ),
                            );
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                return finish_with_neutral_claim_lock_verification(
                                    outcome,
                                    snapshot.verify(),
                                );
                            }
                            return outcome;
                        }
                    }
                }
                // Acquire the short-lived non-blocking claims lock AFTER all
                // slow cleanliness, nested-repository, and eligibility checks
                // so `claims.lock` is held only across physical quarantine.
                let claim_matches = |claims: &[crate::sync::PathClaim]| {
                    claims.iter().any(|claim| {
                        claim.agent_id == binding.name
                            || claim_owner_agent_id
                                .as_deref()
                                .is_some_and(|owner| claim.agent_id == owner)
                    })
                };
                let claim_active = if let Some(snapshot) = held_claims {
                    claim_matches(snapshot.claims())
                } else {
                    let snapshot = try_lock_gc_claims_or_absent_guard(repo)?;
                    let active = claim_matches(snapshot.claims());
                    _recovery_claims_guard = Some(snapshot);
                    active
                };
                if claim_active {
                    // Verify and release locally acquired `claims.lock` BEFORE
                    // non-destructive abort registry bookkeeping.
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        snapshot.verify()?;
                    }
                    return abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::ActiveClaim,
                            "managed worktree lane acquired an active durable path claim before quarantine"
                                .to_string(),
                        ),
                    );
                }
                // Final fast target identity recheck right at the quarantine boundary.
                let boundary_target = gc_target_if_present(&verified.path)?;
                if let Err(error) = ensure_gc_target_snapshot_matches(
                    &operation.name,
                    &target,
                    boundary_target.as_ref(),
                ) {
                    if let Some(snapshot) = _recovery_claims_guard.take() {
                        snapshot.verify()?;
                    }
                    return abort_prepared_run_retirement(
                        repo,
                        store,
                        lock,
                        registry,
                        &binding,
                        &worktree_quarantine,
                        prepared_quarantine,
                        (
                            RunLanePreservationReason::TargetLiveOrUnknown,
                            error.to_string(),
                        ),
                    );
                }
            }
        } else {
            verify_recovering_branch(
                repo,
                &binding,
                expected_branch_oid,
                operation.delete_branch,
                true,
            )?;
            if path_exists {
                let verified = verify_managed_worktree_binding(
                    repo,
                    &store.repository,
                    &binding,
                    operation.delete_branch,
                )?;
                let current_target = gc_target_if_present(&verified.path)?;
                if let Some(ManagedRemovalSafety::GarbageCollection { target, .. }) =
                    operation.removal_safety.as_ref()
                {
                    ensure_gc_target_snapshot_matches(
                        &operation.name,
                        target,
                        current_target.as_ref(),
                    )?;
                }
                if let Some(target) = current_target.as_ref() {
                    match target_liveness(target) {
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Clear => {}
                        #[cfg(target_os = "linux")]
                        WorktreeTargetLiveness::Live(evidence) => bail!(
                            "pending removal '{}' refused target liveness state=live before quarantine: {}",
                            operation.name,
                            serde_json::to_string(&evidence)
                                .context("failed to encode target liveness evidence")?
                        ),
                        WorktreeTargetLiveness::Unknown(evidence) => bail!(
                            "pending removal '{}' refused target liveness state=unknown before quarantine: {}",
                            operation.name,
                            serde_json::to_string(&evidence)
                                .context("failed to encode target liveness evidence")?
                        ),
                    }
                }
                match operation.removal_safety.as_ref() {
                    Some(ManagedRemovalSafety::GarbageCollection { dirtiness, .. }) => {
                        // Run slow nested-repository and Git dirtiness scans BEFORE
                        // acquiring the short-lived claims serialization lock so GC
                        // never holds `claims.lock` across 60s status/scan operations.
                        if let Some(detail) = inspect_nested_repositories_and_submodules(
                            &verified.path,
                            &binding.metadata_dir,
                        )? {
                            if defer_gc_preservation {
                                return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
                            }
                            bail!("{detail}");
                        }
                        let current = gc_worktree_dirtiness(&verified.path)?;
                        let current_snapshot =
                            managed_gc_dirtiness_snapshot(&current).with_context(|| {
                                format!(
                                    "pending GC removal '{}' observed tracked changes before quarantine",
                                    operation.name
                                )
                            })?;
                        if &current_snapshot != dirtiness {
                            bail!(
                                "pending GC removal '{}' dirtiness changed before quarantine",
                                operation.name
                            );
                        }
                        // Re-check target snapshot and liveness AFTER slow scans.
                        let rechecked_target = gc_target_if_present(&verified.path)?;
                        if let Some(ManagedRemovalSafety::GarbageCollection { target, .. }) =
                            operation.removal_safety.as_ref()
                        {
                            ensure_gc_target_snapshot_matches(
                                &operation.name,
                                target,
                                rechecked_target.as_ref(),
                            )?;
                        }
                        if let Some(target_dir) = rechecked_target.as_ref() {
                            match target_liveness(target_dir) {
                                #[cfg(target_os = "linux")]
                                WorktreeTargetLiveness::Clear => {}
                                #[cfg(target_os = "linux")]
                                WorktreeTargetLiveness::Live(evidence) => bail!(
                                    "pending removal '{}' refused target liveness state=live after scans: {}",
                                    operation.name,
                                    serde_json::to_string(&evidence)
                                        .context("failed to encode target liveness evidence")?
                                ),
                                WorktreeTargetLiveness::Unknown(evidence) => bail!(
                                    "pending removal '{}' refused target liveness state=unknown after scans: {}",
                                    operation.name,
                                    serde_json::to_string(&evidence)
                                        .context("failed to encode target liveness evidence")?
                                ),
                            }
                        }
                        let retry_owner = binding
                            .name
                            .rsplit_once(".attempt-")
                            .map(|(owner, _)| owner);
                        let claim_matches = |claims: &[crate::sync::PathClaim]| {
                            claims.iter().any(|claim| {
                                claim.agent_id == binding.name
                                    || retry_owner.is_some_and(|owner| claim.agent_id == owner)
                            })
                        };
                        let claim_active = if let Some(snapshot) = held_claims {
                            claim_matches(snapshot.claims())
                        } else {
                            let snapshot = try_lock_gc_claims_or_absent_guard(repo)?;
                            let active = claim_matches(snapshot.claims());
                            _recovery_claims_guard = Some(snapshot);
                            active
                        };
                        if claim_active {
                            if let Some(snapshot) = _recovery_claims_guard.take() {
                                snapshot.verify()?;
                            }
                            if defer_gc_preservation {
                                let _ = abort_prepared_run_retirement(
                                    repo,
                                    store,
                                    lock,
                                    registry,
                                    &binding,
                                    &worktree_quarantine,
                                    prepared_quarantine,
                                    (
                                        RunLanePreservationReason::ActiveClaim,
                                        format!(
                                            "pending GC removal '{}' aborted because lane or retry owner holds an active durable path claim",
                                            operation.name
                                        ),
                                    ),
                                )?;
                                return Ok(RemoveRecoveryOutcome::DeferredPreserved {
                                    detail: format!(
                                        "pending GC removal '{}' aborted because lane or retry owner holds an active durable path claim",
                                        operation.name
                                    ),
                                });
                            }
                            bail!(
                                "pending GC removal '{}' refused because lane or retry owner holds an active durable path claim",
                                operation.name
                            );
                        }
                    }
                    Some(ManagedRemovalSafety::Explicit) if operation.force => {}
                    Some(ManagedRemovalSafety::Explicit) => {
                        ensure_clean_worktree(&verified.path).with_context(|| {
                            format!(
                                "pending explicit removal '{}' requires a clean worktree",
                                operation.name
                            )
                        })?;
                    }
                    Some(ManagedRemovalSafety::RunRetirement { .. }) => {
                        unreachable!("RunRetirement handled above")
                    }
                    None => bail!(
                        "legacy pending removal '{}' has ambiguous safety state; rerun explicit remove --force to reauthorize it",
                        operation.name
                    ),
                }
            }
        }
        ensure_removal_worktree_lock(repo, &binding)?;
        let quarantine_result = quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            &binding.path_identity,
        );
        // Verify and release `claims.lock` IMMEDIATELY after physical quarantine
        // so it is never held across authenticated registry saves, rollovers, or
        // retired-lease scavenging.
        let quarantined = if let Some(snapshot) = _recovery_claims_guard.take() {
            finish_with_neutral_claim_lock_verification(quarantine_result, snapshot.verify())?
        } else {
            quarantine_result?
        };
        operation.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
        operation.worktree_quarantine_identity = Some(quarantined);
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::WorktreeQuarantined {
        store.verify_authenticated_registry(lock, registry)?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let worktree_quarantine_identity = operation
            .worktree_quarantine_identity
            .as_ref()
            .context("worktree-quarantined operation lacks its quarantine identity")?;
        if worktree_quarantine_identity != &binding.path_identity {
            bail!("worktree quarantine identity differs from its create-time binding");
        }
        quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            worktree_quarantine_identity,
        )?;
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        let metadata_root = store.repository.common_dir.join("worktrees");
        let prepared_quarantine = metadata_exists
            && metadata_quarantine_exists
            && prepared_bound_directory_quarantine(
                &metadata_root,
                &binding.metadata_dir,
                &metadata_quarantine,
                &binding.metadata_dir_identity,
            )?;
        if metadata_exists == metadata_quarantine_exists && !prepared_quarantine {
            bail!(
                "remove operation '{}' requires exactly one of its metadata source and quarantine to exist",
                operation.name
            );
        }
        if metadata_exists {
            verify_metadata_binding_after_worktree_removal(&store.repository, &binding)?;
            if matches!(
                operation.removal_safety.as_ref(),
                Some(
                    ManagedRemovalSafety::RunRetirement { .. }
                        | ManagedRemovalSafety::GarbageCollection { .. }
                )
            ) {
                if let Some(detail) =
                    inspect_worktree_metadata_private_state(&binding.metadata_dir)?
                {
                    if defer_gc_preservation {
                        return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
                    }
                    bail!("{detail}");
                }
            }
            ensure_removal_worktree_lock(repo, &binding)?;
        } else if matches!(
            operation.removal_safety.as_ref(),
            Some(
                ManagedRemovalSafety::RunRetirement { .. }
                    | ManagedRemovalSafety::GarbageCollection { .. }
            )
        ) {
            if let Some(detail) = inspect_quarantined_metadata_private_state(
                &metadata_root,
                &metadata_quarantine,
                &binding.metadata_dir_identity,
            )? {
                if defer_gc_preservation {
                    return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
                }
                bail!("{detail}");
            }
        }
        let quarantined = quarantine_bound_directory(
            &metadata_root,
            &binding.metadata_dir,
            &metadata_quarantine,
            &binding.metadata_dir_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataQuarantined;
        operation.metadata_quarantine_identity = Some(quarantined);
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::MetadataQuarantined {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let worktree_quarantine_identity = operation
            .worktree_quarantine_identity
            .as_ref()
            .context("metadata-quarantined operation lacks worktree quarantine identity")?;
        if matches!(
            operation.removal_safety.as_ref(),
            Some(
                ManagedRemovalSafety::RunRetirement { .. }
                    | ManagedRemovalSafety::GarbageCollection { .. }
            )
        ) {
            if let Some(detail) = inspect_quarantined_worktree_nested_repositories(
                &binding.root,
                &worktree_quarantine,
                worktree_quarantine_identity,
                true,
            )? {
                if defer_gc_preservation {
                    return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
                }
                bail!("{detail}");
            }
        }
        remove_quarantined_bound_directory(
            &binding.root,
            &worktree_quarantine,
            worktree_quarantine_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::WorktreeDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::WorktreeDeleted {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        let metadata_root = store.repository.common_dir.join("worktrees");
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_quarantine_identity = operation
            .metadata_quarantine_identity
            .as_ref()
            .context("worktree-deleted operation lacks metadata quarantine identity")?;
        if matches!(
            operation.removal_safety.as_ref(),
            Some(
                ManagedRemovalSafety::RunRetirement { .. }
                    | ManagedRemovalSafety::GarbageCollection { .. }
            )
        ) {
            if let Some(detail) = inspect_quarantined_metadata_private_state(
                &metadata_root,
                &metadata_quarantine,
                metadata_quarantine_identity,
            )? {
                if defer_gc_preservation {
                    return Ok(RemoveRecoveryOutcome::DeferredPreserved { detail });
                }
                bail!("{detail}");
            }
        }
        remove_quarantined_bound_directory(
            &metadata_root,
            &metadata_quarantine,
            metadata_quarantine_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::MetadataDeleted {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        if operation.delete_branch {
            let expected =
                expected_branch_oid.context("remove operation lacks expected branch OID")?;
            let run_retirement_branch = match operation.removal_safety.as_ref() {
                Some(ManagedRemovalSafety::RunRetirement {
                    eligibility,
                    retiring_branch_ref_stamp,
                    branch_delete_attempted,
                    ..
                }) => Some((
                    eligibility.clone(),
                    retiring_branch_ref_stamp.clone(),
                    *branch_delete_attempted,
                )),
                _ => None,
            };
            if let Some((eligibility, retiring_branch_ref_stamp, branch_delete_attempted)) =
                run_retirement_branch
            {
                if branch_delete_attempted {
                    // A prior attempt already persisted intent to commit branch
                    // deletion before crashing. Complete idempotently only if the
                    // branch is absent; if any branch with this name still exists,
                    // preserve it unconditionally because we cannot distinguish a
                    // pre-commit crash from post-commit user recreation (including
                    // packed refs or reused inodes).
                    if let Err(err) = verify_attempted_run_retirement_branch_absent(
                        repo,
                        &binding.branch,
                        "managed run lane retirement",
                    ) {
                        if defer_gc_preservation {
                            return Ok(RemoveRecoveryOutcome::DeferredPreserved {
                                detail: err.to_string(),
                            });
                        }
                        return Err(err);
                    }
                } else {
                    let mut mark_delete_attempted = || -> Result<()> {
                        if let Some(ManagedRemovalSafety::RunRetirement {
                            branch_delete_attempted,
                            ..
                        }) = operation.removal_safety.as_mut()
                        {
                            *branch_delete_attempted = true;
                        }
                        registry
                            .operations
                            .insert(operation.name.clone(), operation.clone());
                        store.save(lock, registry)
                    };
                    compare_and_delete_run_retirement_branch(
                        repo,
                        &binding,
                        expected,
                        &eligibility,
                        retiring_branch_ref_stamp.as_ref(),
                        true,
                        "managed run lane retirement",
                        &mut mark_delete_attempted,
                    )?;
                }
            } else {
                compare_and_delete_local_branch(
                    repo,
                    &binding.branch,
                    expected,
                    true,
                    "managed worktree removal",
                )?;
            }
        }
        operation.phase = ManagedWorktreeOperationPhase::BranchDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase != ManagedWorktreeOperationPhase::BranchDeleted {
        bail!(
            "remove operation '{}' has invalid phase {:?}",
            operation.name,
            operation.phase
        );
    }
    store.verify_authenticated_registry(lock, registry)?;
    registry.records.remove(&operation.name);
    registry.operations.remove(&operation.name);
    registry.target_quarantines.remove(&operation.name);
    store.save(lock, registry)?;
    Ok(RemoveRecoveryOutcome::Completed)
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

fn deterministic_remove_quarantine_path(
    root: &Path,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> PathBuf {
    remove_quarantine_path_with_prefix(root, ".mars-remove-", kind, name, identity)
}

fn remove_quarantine_path_with_prefix(
    root: &Path,
    prefix: &str,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> PathBuf {
    let payload = format!(
        "{kind}\0{name}\0{:016x}\0{:016x}",
        identity.device, identity.file
    );
    root.join(format!(
        "{prefix}{kind}-{}",
        stable_checksum(payload.as_bytes())
    ))
}

fn verify_remove_quarantine_path(
    observed: &Path,
    root: &Path,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> Result<PathBuf> {
    // The authenticated journal retains the coordinates written before the rename.
    let current = deterministic_remove_quarantine_path(root, kind, name, identity);
    if observed == current {
        return Ok(current);
    }
    let legacy = remove_quarantine_path_with_prefix(root, ".maco-remove-", kind, name, identity);
    if observed == legacy {
        return Ok(legacy);
    }
    bail!("remove operation {kind} quarantine path is not deterministic");
}

fn operation_worktree_quarantine_path(operation: &ManagedWorktreeOperation) -> Result<PathBuf> {
    let binding = operation
        .binding
        .as_ref()
        .context("remove operation lacks its managed binding")?;
    let observed = operation
        .worktree_quarantine_path
        .as_ref()
        .context("remove operation lacks its worktree quarantine path")?;
    verify_remove_quarantine_path(
        observed,
        &binding.root,
        "worktree",
        &binding.name,
        &binding.path_identity,
    )
}

fn operation_metadata_quarantine_path(operation: &ManagedWorktreeOperation) -> Result<PathBuf> {
    let binding = operation
        .binding
        .as_ref()
        .context("remove operation lacks its managed binding")?;
    let metadata_root = binding
        .metadata_dir
        .parent()
        .context("managed metadata binding has no parent")?;
    let observed = operation
        .metadata_quarantine_path
        .as_ref()
        .context("remove operation lacks its metadata quarantine path")?;
    verify_remove_quarantine_path(
        observed,
        metadata_root,
        "metadata",
        &binding.name,
        &binding.metadata_dir_identity,
    )
}

fn quarantine_bound_directory(
    root_path: &Path,
    source_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    let root = SafeRoot::open_existing(root_path)?;
    if source_path.parent() != Some(root.path()) || quarantine_path.parent() != Some(root.path()) {
        bail!("bound source or quarantine is not a direct child of its recorded root");
    }
    let source_name = source_path
        .file_name()
        .context("bound source directory has no final component")?;
    let quarantine_name = quarantine_path
        .file_name()
        .context("bound quarantine directory has no final component")?;
    quarantine_direct_child_directory(&root, source_name, quarantine_name, expected)
}

fn prepared_bound_directory_quarantine(
    root_path: &Path,
    source_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let root = SafeRoot::open_existing(root_path)?;
        if source_path.parent() != Some(root.path())
            || quarantine_path.parent() != Some(root.path())
        {
            bail!("prepared quarantine is outside its bound root");
        }
        crate::safe_state::prepared_directory_quarantine(
            &root,
            source_path
                .file_name()
                .context("quarantine source name missing")?,
            quarantine_path
                .file_name()
                .context("quarantine destination name missing")?,
            expected,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root_path, source_path, quarantine_path, expected);
        Ok(false)
    }
}

fn remove_quarantined_bound_directory(
    root_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<bool> {
    let root = SafeRoot::open_existing(root_path)?;
    if quarantine_path.parent() != Some(root.path()) {
        bail!("bound quarantine is not a direct child of its recorded root");
    }
    let quarantine_name = quarantine_path
        .file_name()
        .context("bound quarantine directory has no final component")?;
    remove_quarantined_direct_child_tree(
        &root,
        quarantine_name,
        expected,
        TreeLinkPolicy::UnlinkLinks,
    )
}

fn ensure_original_binding_absent(path: &Path, kind: &str) -> Result<()> {
    if path_entry_exists(path)? {
        bail!("{kind} source path reappeared after durable quarantine");
    }
    Ok(())
}

fn ensure_removal_worktree_lock(repo: &Repository, binding: &ManagedWorktreeBinding) -> Result<()> {
    const LEGACY_REMOVAL_LOCK_REASON: &str =
        "MACO removal quarantine; child process must be stopped";
    let is_removal_reason =
        |reason: &str| matches!(reason, REMOVAL_LOCK_REASON | LEGACY_REMOVAL_LOCK_REASON);
    if path_entry_exists(&binding.metadata_dir.join("index.lock"))? {
        bail!(
            "managed worktree '{}' has an active Git index lock; stop the child before removal",
            binding.name
        );
    }
    let worktree = repo.find_worktree(&binding.name).with_context(|| {
        format!(
            "failed to find worktree '{}' before quarantine",
            binding.name
        )
    })?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Unlocked => worktree
            .lock(Some(REMOVAL_LOCK_REASON))
            .with_context(|| format!("failed to lock worktree '{}' for removal", binding.name))?,
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => {}
        WorktreeLockStatus::Locked(_) => bail!(
            "managed worktree '{}' is locked by another owner; stop it before removal",
            binding.name
        ),
    }
    match worktree
        .is_locked()
        .with_context(|| format!("failed to recheck worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => Ok(()),
        _ => bail!("managed worktree removal lock was not retained"),
    }
}

fn inspect_foreign_worktree_lock(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
) -> Result<Option<String>> {
    const LEGACY_REMOVAL_LOCK_REASON: &str =
        "MACO removal quarantine; child process must be stopped";
    let is_removal_reason =
        |reason: &str| matches!(reason, REMOVAL_LOCK_REASON | LEGACY_REMOVAL_LOCK_REASON);
    if path_entry_exists(&binding.metadata_dir.join("index.lock"))? {
        return Ok(Some(format!(
            "managed worktree '{}' has an active Git index lock",
            binding.name
        )));
    }
    let Ok(worktree) = repo.find_worktree(&binding.name) else {
        return Ok(None);
    };
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Unlocked => Ok(None),
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => Ok(None),
        WorktreeLockStatus::Locked(reason) => Ok(Some(format!(
            "managed worktree '{}' is locked by another owner ({})",
            binding.name,
            reason.unwrap_or_else(|| "no reason recorded".to_string())
        ))),
    }
}

fn unlock_verified_removal_worktree_lock(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
) -> Result<()> {
    const LEGACY_REMOVAL_LOCK_REASON: &str =
        "MACO removal quarantine; child process must be stopped";
    let is_removal_reason =
        |reason: &str| matches!(reason, REMOVAL_LOCK_REASON | LEGACY_REMOVAL_LOCK_REASON);
    let Ok(worktree) = repo.find_worktree(&binding.name) else {
        return Ok(());
    };
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => {
            worktree.unlock().with_context(|| {
                format!(
                    "failed to unlock MARS removal lock for preserved worktree '{}'",
                    binding.name
                )
            })
        }
        WorktreeLockStatus::Unlocked | WorktreeLockStatus::Locked(_) => Ok(()),
    }
}

fn cleanup_create_branch_if_owned(
    repo: &Repository,
    operation: &ManagedWorktreeOperation,
) -> Result<()> {
    if operation.branch_ownership != ManagedBranchOwnership::CreatedByMars {
        return Ok(());
    }
    let expected = operation
        .owned_branch_oid
        .as_deref()
        .map(Oid::from_str)
        .transpose()
        .context("create operation owned branch OID is malformed")?
        .context("create operation marked branch-owned without an owned OID")?;
    let (Some(expected_stamp), Some(expected_line)) = (
        operation.created_branch_ref_stamp.as_ref(),
        operation.created_branch_reflog_first_line.as_deref(),
    ) else {
        // Without complete creation-time stamp + unique reflog proof (e.g.
        // legacy operations or repos with reflogs disabled), preserve the
        // branch while allowing safe recovery of the remaining creation state.
        return Ok(());
    };
    let branch = operation.branch.as_str();
    validate_branch_name(branch)?;
    let reference_name = format!("refs/heads/{branch}");
    let mut transaction = repo
        .transaction()
        .context("failed to start ref transaction for failed worktree creation cleanup")?;
    transaction.lock_ref(&reference_name).with_context(|| {
        format!("failed to lock branch '{branch}' for failed worktree creation cleanup")
    })?;
    match local_branch_oid(repo, branch)? {
        None => return Ok(()),
        Some(observed) if observed != expected => bail!(
            "branch '{branch}' changed before failed worktree creation cleanup; expected {expected}, observed {observed}; preserving it"
        ),
        Some(_) => {}
    }
    verify_retiring_branch_ref_stamp(
        repo,
        branch,
        Some(expected_stamp),
        "failed worktree creation cleanup",
    )?;
    let last_line =
        read_branch_reflog_lines_bounded(repo, branch)?.and_then(|lines| lines.into_iter().last());
    if last_line.as_deref() != Some(expected_line) {
        bail!(
            "branch '{branch}' reflog creation entry changed before failed worktree creation cleanup; preserving it"
        );
    }
    with_locked_worktree_heads(repo, branch, "failed worktree creation cleanup", || {
        transaction.remove(&reference_name).with_context(|| {
            format!(
                "failed to stage branch '{branch}' deletion for failed worktree creation cleanup"
            )
        })?;
        transaction.commit().with_context(|| {
            format!(
                "failed to commit branch '{branch}' deletion for failed worktree creation cleanup"
            )
        })
    })
}

fn compare_and_delete_local_branch(
    repo: &Repository,
    branch: &str,
    expected: Oid,
    missing_ok: bool,
    action: &str,
) -> Result<()> {
    validate_branch_name(branch)?;
    let reference_name = format!("refs/heads/{branch}");
    let mut transaction = repo
        .transaction()
        .with_context(|| format!("failed to start ref transaction for {action}"))?;
    transaction
        .lock_ref(&reference_name)
        .with_context(|| format!("failed to lock branch '{branch}' for {action}"))?;
    match local_branch_oid(repo, branch)? {
        None if missing_ok => return Ok(()),
        None => bail!("branch '{branch}' disappeared before {action}"),
        Some(observed) if observed != expected => bail!(
            "branch '{branch}' changed before {action}; expected {expected}, observed {observed}; preserving it"
        ),
        Some(_) => {}
    }
    ensure_branch_not_checked_out_elsewhere(repo, branch, None, action)?;
    transaction
        .remove(&reference_name)
        .with_context(|| format!("failed to stage branch '{branch}' deletion for {action}"))?;
    transaction
        .commit()
        .with_context(|| format!("failed to commit branch '{branch}' deletion for {action}"))
}

#[cfg(test)]
type RunRetirementPostCommitHook =
    Box<dyn Fn(&Repository, &str) -> Result<()> + Send + Sync + 'static>;

#[cfg(test)]
static RUN_RETIREMENT_POST_COMMIT_HOOK: std::sync::Mutex<Option<RunRetirementPostCommitHook>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
#[allow(dead_code)]
struct RunRetirementPostCommitHookGuard;

#[cfg(test)]
impl Drop for RunRetirementPostCommitHookGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = RUN_RETIREMENT_POST_COMMIT_HOOK.lock() {
            *guard = None;
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn set_run_retirement_post_commit_hook(
    hook: RunRetirementPostCommitHook,
) -> RunRetirementPostCommitHookGuard {
    if let Ok(mut guard) = RUN_RETIREMENT_POST_COMMIT_HOOK.lock() {
        *guard = Some(hook);
    }
    RunRetirementPostCommitHookGuard
}

#[cfg(test)]
fn run_retirement_post_commit_hook(repo: &Repository, integration_ref: &str) -> Result<()> {
    let guard = RUN_RETIREMENT_POST_COMMIT_HOOK
        .lock()
        .map_err(|_| anyhow::anyhow!("run retirement post-commit hook mutex poisoned"))?;
    if let Some(hook) = guard.as_ref() {
        hook(repo, integration_ref)?;
    }
    Ok(())
}

fn symref_chain_targets_branch(
    repo: &Repository,
    initial_target: Option<String>,
    target_ref: &str,
    checkout_label: &str,
    action: &str,
) -> Result<bool> {
    const MAX_SYMREF_HOPS: usize = 16;
    let mut visited = BTreeSet::new();
    let mut current_target = initial_target;
    for _ in 0..MAX_SYMREF_HOPS {
        let Some(ref_name) = current_target else {
            return Ok(false);
        };
        if ref_name == target_ref {
            return Ok(true);
        }
        if !visited.insert(ref_name.clone()) {
            bail!(
                "symbolic HEAD chain for {checkout_label} contains a cycle at '{ref_name}' before {action}; preserving branch"
            );
        }
        match repo.find_reference(&ref_name) {
            Ok(next) => {
                let kind = next.kind().with_context(|| {
                    format!(
                        "reference '{ref_name}' in HEAD chain for {checkout_label} has unknown type before {action}"
                    )
                })?;
                if kind == git2::ReferenceType::Direct {
                    return Ok(false);
                }
                current_target = next
                    .symbolic_target()
                    .with_context(|| {
                        format!(
                            "failed to decode symbolic target '{ref_name}' in HEAD chain for {checkout_label} before {action}"
                        )
                    })?
                    .map(str::to_string);
            }
            Err(error) if error.code() == ErrorCode::NotFound => {
                // Unborn / dangling symbolic target: terminal name already checked against target_ref.
                return Ok(false);
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to resolve symbolic HEAD chain reference '{ref_name}' for {checkout_label} before {action}"
                    )
                });
            }
        }
    }
    bail!(
        "symbolic HEAD chain for {checkout_label} exceeded {MAX_SYMREF_HOPS} hops before {action}; preserving branch"
    )
}

fn head_ref_chain_targets_branch(
    repo: &Repository,
    head: &git2::Reference<'_>,
    target_ref: &str,
    checkout_label: &str,
    action: &str,
) -> Result<bool> {
    let initial_target = head
        .symbolic_target()
        .with_context(|| {
            format!("failed to decode HEAD symbolic target for {checkout_label} before {action}")
        })?
        .map(str::to_string);
    symref_chain_targets_branch(repo, initial_target, target_ref, checkout_label, action)
}

fn is_mars_remove_quarantine_worktree_entry(name: &str) -> bool {
    name.starts_with(".mars-remove-")
        || name.starts_with(".mars-delete-")
        || name.starts_with(".maco-delete-")
}

enum DirectLooseHead<'a> {
    Symbolic(&'a str),
    DirectOid,
    IncompleteOrUnrecognized,
}

fn parse_complete_loose_head(bytes: &[u8], object_format: git2::ObjectFormat) -> DirectLooseHead<'_> {
    // Require a trailing newline so a concurrent non-atomic write (such as
    // libgit2's `git_worktree_add` creating an empty or partially flushed
    // `.git/worktrees/<name>/HEAD`) is never mistaken for a complete HEAD.
    if !bytes.ends_with(b"\n") {
        return DirectLooseHead::IncompleteOrUnrecognized;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return DirectLooseHead::IncompleteOrUnrecognized;
    };
    let line = text.trim_end_matches(['\r', '\n']);
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return DirectLooseHead::IncompleteOrUnrecognized;
    }
    if let Some(rest) = line.strip_prefix("ref:") {
        let target = rest.trim_start_matches([' ', '\t']);
        if target.is_empty() || target.chars().any(char::is_whitespace) {
            return DirectLooseHead::IncompleteOrUnrecognized;
        }
        return DirectLooseHead::Symbolic(target);
    }
    let expected_hex_len = match object_format {
        git2::ObjectFormat::Sha1 => 40,
        git2::ObjectFormat::Sha256 => 64,
        _ => return DirectLooseHead::IncompleteOrUnrecognized,
    };
    if line.len() == expected_hex_len && line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return DirectLooseHead::DirectOid;
    }
    DirectLooseHead::IncompleteOrUnrecognized
}

enum DirectHeadRead {
    Bytes(Vec<u8>),
    Missing,
    FallbackToGit2,
}

fn read_linked_worktree_head_nofollow(head_path: &Path) -> Result<DirectHeadRead> {
    let meta = match fs::symlink_metadata(head_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(DirectHeadRead::Missing),
        Err(_) => return Ok(DirectHeadRead::FallbackToGit2),
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_WORKTREE_HEAD_BYTES
    {
        return Ok(DirectHeadRead::FallbackToGit2);
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = match open_opts.open(head_path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(DirectHeadRead::Missing),
        Err(_) => return Ok(DirectHeadRead::FallbackToGit2),
    };
    use std::io::Read as _;
    let mut bytes = Vec::new();
    match std::io::Read::take(&mut file, MAX_WORKTREE_HEAD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
    {
        Ok(_) if bytes.len() as u64 <= MAX_WORKTREE_HEAD_BYTES => Ok(DirectHeadRead::Bytes(bytes)),
        Ok(_) | Err(_) => Ok(DirectHeadRead::FallbackToGit2),
    }
}

fn inspect_linked_worktree_targets_branch(
    repo: &Repository,
    wt_name: &str,
    target_ref: &str,
    action: &str,
) -> Result<bool> {
    // Sibling worktree materialization (`git_worktree_add` in libgit2) creates
    // `.git/worktrees/<name>/` and writes `gitdir`/`commondir`/`HEAD`
    // non-atomically, momentarily exposing a missing or 0-byte `HEAD`.
    // Retry briefly for transient mid-write windows; genuinely corrupted
    // permanent `HEAD` files still fall through and fail closed.
    const TRANSIENT_HEAD_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    let wt_metadata_dir = repo.commondir().join("worktrees").join(wt_name);
    let wt_head_path = wt_metadata_dir.join("HEAD");
    let label = format!("linked worktree '{wt_name}'");
    let object_format = repo.object_format();
    let deadline = Instant::now() + TRANSIENT_HEAD_RETRY_TIMEOUT;
    let mut backoff = Duration::from_millis(1);

    loop {
        match read_linked_worktree_head_nofollow(&wt_head_path)? {
            DirectHeadRead::Missing => {
                if !path_entry_exists(&wt_metadata_dir)? {
                    return Ok(false);
                }
                if Instant::now() < deadline {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(25));
                    continue;
                }
                break;
            }
            DirectHeadRead::Bytes(bytes) => match parse_complete_loose_head(&bytes, object_format) {
                DirectLooseHead::Symbolic(sym_target) => {
                    if sym_target == target_ref {
                        return Ok(true);
                    }
                    break;
                }
                DirectLooseHead::DirectOid => return Ok(false),
                DirectLooseHead::IncompleteOrUnrecognized => {
                    if !path_entry_exists(&wt_metadata_dir)? {
                        return Ok(false);
                    }
                    if Instant::now() < deadline {
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(Duration::from_millis(25));
                        continue;
                    }
                    break;
                }
            },
            DirectHeadRead::FallbackToGit2 => break,
        }
    }

    let wt = match repo.find_worktree(wt_name) {
        Ok(wt) => wt,
        Err(error)
            if error.code() == ErrorCode::NotFound && !path_entry_exists(&wt_metadata_dir)? =>
        {
            return Ok(false);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to open linked worktree '{wt_name}' before {action}")
            });
        }
    };
    let wt_repo = match Repository::open_from_worktree(&wt) {
        Ok(wt_repo) => wt_repo,
        Err(error)
            if error.code() == ErrorCode::NotFound && !path_entry_exists(&wt_metadata_dir)? =>
        {
            return Ok(false);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to open repository for linked worktree '{wt_name}' before {action}")
            });
        }
    };
    let wt_head = match wt_repo.find_reference("HEAD") {
        Ok(wt_head) => wt_head,
        Err(error)
            if error.code() == ErrorCode::NotFound && !path_entry_exists(&wt_metadata_dir)? =>
        {
            return Ok(false);
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to inspect HEAD of linked worktree '{wt_name}' before {action}")
            });
        }
    };
    head_ref_chain_targets_branch(&wt_repo, &wt_head, target_ref, &label, action)
}

fn ensure_branch_not_checked_out_elsewhere(
    repo: &Repository,
    branch: &str,
    exclude_worktree_name: Option<&str>,
    action: &str,
) -> Result<()> {
    let target_ref = format!("refs/heads/{branch}");
    let head = repo
        .find_reference("HEAD")
        .with_context(|| format!("failed to inspect primary HEAD before {action}"))?;
    if head_ref_chain_targets_branch(repo, &head, &target_ref, "primary worktree", action)? {
        bail!(
            "branch '{branch}' is currently checked out in the primary worktree before {action}; preserving it"
        );
    }
    let worktrees = repo
        .worktrees()
        .with_context(|| format!("failed to enumerate linked worktrees before {action}"))?;
    for idx in 0..worktrees.len() {
        let wt_name = worktrees
            .get(idx)
            .with_context(|| {
                format!("failed to decode linked worktree name at index {idx} before {action}")
            })?
            .with_context(|| {
                format!("linked worktree name at index {idx} was missing before {action}")
            })?;
        if exclude_worktree_name == Some(wt_name)
            || is_mars_remove_quarantine_worktree_entry(wt_name)
        {
            continue;
        }
        if inspect_linked_worktree_targets_branch(repo, wt_name, &target_ref, action)? {
            bail!(
                "branch '{branch}' is currently checked out in linked worktree '{wt_name}' before {action}; preserving it"
            );
        }
    }
    Ok(())
}

fn with_locked_worktree_heads<F>(
    repo: &Repository,
    branch: &str,
    action: &str,
    commit_fn: F,
) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    let mut primary_head_tx = repo
        .transaction()
        .with_context(|| format!("failed to start primary HEAD lock transaction for {action}"))?;
    primary_head_tx
        .lock_ref("HEAD")
        .with_context(|| format!("failed to lock primary HEAD before {action}"))?;

    let mut worktree_names = BTreeSet::new();
    let worktrees = repo
        .worktrees()
        .with_context(|| format!("failed to enumerate linked worktrees before {action}"))?;
    for idx in 0..worktrees.len() {
        let wt_name = worktrees
            .get(idx)
            .with_context(|| {
                format!("failed to decode linked worktree name at index {idx} before {action}")
            })?
            .with_context(|| {
                format!("linked worktree name at index {idx} was missing before {action}")
            })?;
        if is_mars_remove_quarantine_worktree_entry(wt_name) {
            continue;
        }
        worktree_names.insert(wt_name.to_string());
    }

    let mut linked_repos = Vec::with_capacity(worktree_names.len());
    for wt_name in &worktree_names {
        let wt = repo.find_worktree(wt_name).with_context(|| {
            format!("failed to open linked worktree '{wt_name}' before {action}")
        })?;
        let wt_repo = Repository::open_from_worktree(&wt).with_context(|| {
            format!("failed to open repository for linked worktree '{wt_name}' before {action}")
        })?;
        linked_repos.push((wt_name.clone(), wt_repo));
    }

    let mut linked_head_txs = Vec::with_capacity(linked_repos.len());
    for (wt_name, wt_repo) in &linked_repos {
        let mut wt_tx = wt_repo.transaction().with_context(|| {
            format!(
                "failed to start HEAD lock transaction for linked worktree '{wt_name}' before {action}"
            )
        })?;
        wt_tx.lock_ref("HEAD").with_context(|| {
            format!("failed to lock HEAD of linked worktree '{wt_name}' before {action}")
        })?;
        linked_head_txs.push(wt_tx);
    }

    // Re-enumerate linked worktrees after acquiring all HEAD locks so a
    // concurrently registered worktree cannot escape checkout verification.
    let mut post_lock_names = BTreeSet::new();
    let post_worktrees = repo
        .worktrees()
        .with_context(|| format!("failed to re-enumerate linked worktrees before {action}"))?;
    for idx in 0..post_worktrees.len() {
        let wt_name = post_worktrees
            .get(idx)
            .with_context(|| {
                format!("failed to decode linked worktree name at index {idx} before {action}")
            })?
            .with_context(|| {
                format!("linked worktree name at index {idx} was missing before {action}")
            })?;
        if is_mars_remove_quarantine_worktree_entry(wt_name) {
            continue;
        }
        post_lock_names.insert(wt_name.to_string());
    }
    if post_lock_names != worktree_names {
        bail!(
            "linked worktree set changed while locking HEADs before {action}; preserving branch '{branch}'"
        );
    }

    // Final checkout verification under held primary + linked HEAD locks.
    ensure_branch_not_checked_out_elsewhere(repo, branch, None, action)?;
    let result = commit_fn();
    drop(linked_head_txs);
    drop(primary_head_tx);
    result
}

fn verify_retiring_branch_ref_stamp(
    repo: &Repository,
    branch: &str,
    expected_stamp: Option<&BranchRefStamp>,
    action: &str,
) -> Result<()> {
    let Some(expected) = expected_stamp else {
        bail!("branch '{branch}' lacks retiring loose ref stamp before {action}; preserving it");
    };
    let Some(observed) = capture_loose_branch_ref_stamp(repo, branch)? else {
        bail!(
            "branch '{branch}' loose ref file is absent (e.g. packed or recreated) before {action}; preserving it"
        );
    };
    if &observed != expected {
        bail!(
            "branch '{branch}' loose ref stamp changed before {action} (possible user recreation); preserving it"
        );
    }
    Ok(())
}

fn verify_attempted_run_retirement_branch_absent(
    repo: &Repository,
    branch: &str,
    action: &str,
) -> Result<()> {
    validate_branch_name(branch)?;
    let retiring_ref = format!("refs/heads/{branch}");
    let mut probe_tx = repo.transaction().with_context(|| {
        format!("failed to start retiring ref recovery probe transaction for {action}")
    })?;
    match probe_tx.lock_ref(&retiring_ref) {
        Ok(()) => {
            if inspect_direct_local_branch_oid(repo, &retiring_ref)?.is_some() {
                bail!(
                    "branch '{branch}' still exists during recovery after {action} already attempted deletion; preserving it rather than deleting a potentially recreated branch"
                );
            }
            drop(probe_tx);
            Ok(())
        }
        Err(error) if error.code() == ErrorCode::Locked => {
            // If libgit2 crashed between unlinking the loose ref and removing
            // `<ref>.lock`, or if a foreign writer holds a lock on an absent
            // ref name, complete idempotently when the branch is already absent
            // WITHOUT touching or removing the lock file (preserving foreign locks).
            if inspect_direct_local_branch_oid(repo, &retiring_ref)?.is_none() {
                return Ok(());
            }
            bail!(
                "branch '{branch}' is locked and still exists during recovery after {action} already attempted deletion; preserving it"
            );
        }
        Err(error) => Err(error).with_context(|| {
            format!("failed to lock branch '{branch}' for post-attempt recovery probe in {action}")
        }),
    }
}

/// Deletes a MARS-owned retiring branch while enforcing direct-reference checks
/// and integration-ref ancestry under held libgit2 transactions.
///
/// For `MergedInto`, two separate `git2::Transaction` instances are locked in
/// deterministic lexicographical order so `retiring_tx.commit()` cannot unlock
/// `integration_ref` before `retiring_ref` is deleted (libgit2 1.9.3 iterates
/// a single transaction's lock map in hash order and unlocks unmodified refs).
#[allow(clippy::too_many_arguments)]
fn compare_and_delete_run_retirement_branch(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
    expected: Oid,
    eligibility: &RunRetirementBranchEligibility,
    expected_branch_ref_stamp: Option<&BranchRefStamp>,
    missing_ok: bool,
    action: &str,
    on_before_commit: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let branch = binding.branch.as_str();
    validate_branch_name(branch)?;
    let retiring_ref = format!("refs/heads/{branch}");
    match eligibility {
        RunRetirementBranchEligibility::ZeroCommit { base_oid } => {
            let expected_base = Oid::from_str(base_oid)
                .context("run retirement zero-commit eligibility has malformed base OID")?;
            if expected != expected_base {
                bail!(
                    "branch '{branch}' expected OID {expected} does not match zero-commit base OID {expected_base} for {action}; preserving it"
                );
            }
            let mut retiring_tx = repo
                .transaction()
                .with_context(|| format!("failed to start ref transaction for {action}"))?;
            retiring_tx
                .lock_ref(&retiring_ref)
                .with_context(|| format!("failed to lock branch '{branch}' for {action}"))?;
            match inspect_direct_local_branch_oid(repo, &retiring_ref)? {
                None if missing_ok => return Ok(()),
                None => bail!("branch '{branch}' disappeared before {action}"),
                Some((_, kind)) if kind != git2::ReferenceType::Direct => bail!(
                    "branch '{branch}' is not a direct reference before {action}; preserving it"
                ),
                Some((observed, _)) if observed != expected => bail!(
                    "branch '{branch}' changed before {action}; expected {expected}, observed {observed}; preserving it"
                ),
                Some(_) => {}
            }
            verify_created_branch_ownership_continuity(repo, binding, expected, action)?;
            verify_retiring_branch_ref_stamp(repo, branch, expected_branch_ref_stamp, action)?;
            ensure_branch_not_checked_out_elsewhere(repo, branch, None, action)?;
            with_locked_worktree_heads(repo, branch, action, || {
                on_before_commit()?;
                retiring_tx.remove(&retiring_ref).with_context(|| {
                    format!("failed to stage branch '{branch}' deletion for {action}")
                })?;
                retiring_tx.commit().with_context(|| {
                    format!("failed to commit branch '{branch}' deletion for {action}")
                })
            })
        }
        RunRetirementBranchEligibility::MergedInto { integration_ref } => {
            let canonical_integration_ref =
                validate_run_retirement_integration_ref_format(integration_ref, branch)?;
            // For post-deletion idempotent recovery (`missing_ok`), first check
            // under a retiring-ref-only lock whether the retiring branch is
            // already absent. If so, complete idempotently without locking
            // `integration_ref` so a surviving `<integration_ref>.lock` left
            // by a crash between `retiring_tx.commit()` and `drop(integration_tx)`
            // (or a foreign integration lock) cannot block recovery.
            if missing_ok {
                let mut probe_tx = repo.transaction().with_context(|| {
                    format!("failed to start retiring ref probe transaction for {action}")
                })?;
                probe_tx.lock_ref(&retiring_ref).with_context(|| {
                    format!("failed to lock branch '{branch}' for idempotent probe in {action}")
                })?;
                if inspect_direct_local_branch_oid(repo, &retiring_ref)?.is_none() {
                    drop(probe_tx);
                    return Ok(());
                }
                drop(probe_tx);
            }
            let mut integration_tx = repo.transaction().with_context(|| {
                format!("failed to start integration ref transaction for {action}")
            })?;
            let mut retiring_tx = repo.transaction().with_context(|| {
                format!("failed to start retiring ref transaction for {action}")
            })?;
            if canonical_integration_ref.as_str() < retiring_ref.as_str() {
                integration_tx
                    .lock_ref(&canonical_integration_ref)
                    .with_context(|| {
                        format!(
                            "failed to lock integration ref '{canonical_integration_ref}' for {action}"
                        )
                    })?;
                retiring_tx
                    .lock_ref(&retiring_ref)
                    .with_context(|| format!("failed to lock branch '{branch}' for {action}"))?;
            } else {
                retiring_tx
                    .lock_ref(&retiring_ref)
                    .with_context(|| format!("failed to lock branch '{branch}' for {action}"))?;
                integration_tx
                    .lock_ref(&canonical_integration_ref)
                    .with_context(|| {
                        format!(
                            "failed to lock integration ref '{canonical_integration_ref}' for {action}"
                        )
                    })?;
            }
            match inspect_direct_local_branch_oid(repo, &retiring_ref)? {
                None if missing_ok => {
                    drop(retiring_tx);
                    drop(integration_tx);
                    return Ok(());
                }
                None => bail!("branch '{branch}' disappeared before {action}"),
                Some((_, kind)) if kind != git2::ReferenceType::Direct => bail!(
                    "branch '{branch}' is not a direct reference before {action}; preserving it"
                ),
                Some((observed, _)) if observed != expected => bail!(
                    "branch '{branch}' changed before {action}; expected {expected}, observed {observed}; preserving it"
                ),
                Some(_) => {}
            }
            let Some((trunk_oid, trunk_kind)) =
                inspect_direct_local_branch_oid(repo, &canonical_integration_ref)?
            else {
                bail!(
                    "integration reference '{canonical_integration_ref}' disappeared before {action}; preserving branch '{branch}'"
                );
            };
            if trunk_kind != git2::ReferenceType::Direct {
                bail!(
                    "integration reference '{canonical_integration_ref}' is not a direct reference before {action}; preserving branch '{branch}'"
                );
            }
            repo.find_commit(trunk_oid).with_context(|| {
                format!(
                    "integration reference '{canonical_integration_ref}' does not point to a commit before {action}"
                )
            })?;
            let is_merged = expected == trunk_oid
                || repo
                    .graph_descendant_of(trunk_oid, expected)
                    .with_context(|| {
                        format!(
                            "failed to verify branch '{branch}' ancestry against '{canonical_integration_ref}' before {action}"
                        )
                    })?;
            if !is_merged {
                bail!(
                    "branch '{branch}' ({expected}) is no longer an ancestor of '{canonical_integration_ref}' ({trunk_oid}) before {action}; preserving it"
                );
            }
            verify_created_branch_ownership_continuity(repo, binding, expected, action)?;
            verify_retiring_branch_ref_stamp(repo, branch, expected_branch_ref_stamp, action)?;
            ensure_branch_not_checked_out_elsewhere(repo, branch, None, action)?;
            with_locked_worktree_heads(repo, branch, action, || {
                on_before_commit()?;
                retiring_tx.remove(&retiring_ref).with_context(|| {
                    format!("failed to stage branch '{branch}' deletion for {action}")
                })?;
                retiring_tx.commit().with_context(|| {
                    format!("failed to commit branch '{branch}' deletion for {action}")
                })
            })?;
            #[cfg(test)]
            run_retirement_post_commit_hook(repo, &canonical_integration_ref)?;
            drop(integration_tx);
            Ok(())
        }
    }
}

fn local_branch_oid(repo: &Repository, branch: &str) -> Result<Option<Oid>> {
    match repo.find_branch(branch, BranchType::Local) {
        Ok(branch) => Ok(branch.get().target()),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("failed to inspect local branch '{branch}'"))
        }
    }
}

fn verify_recovering_branch(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
    expected_oid: Option<Oid>,
    delete_branch: bool,
    worktree_or_metadata_exists: bool,
) -> Result<()> {
    if !delete_branch {
        return Ok(());
    }
    match local_branch_oid(repo, &binding.branch)? {
        Some(observed) if Some(observed) == expected_oid => Ok(()),
        Some(_) => bail!(
            "managed branch '{}' changed during remove recovery",
            binding.branch
        ),
        None if !worktree_or_metadata_exists => Ok(()),
        None => bail!(
            "managed branch '{}' disappeared before bound directories were removed",
            binding.branch
        ),
    }
}

fn verify_metadata_binding_after_worktree_removal(
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
) -> Result<()> {
    let metadata_root = SafeRoot::open_existing(repository.common_dir.join("worktrees"))?;
    if binding.metadata_dir.parent() != Some(metadata_root.path())
        || identity_for_path(&binding.metadata_dir)? != binding.metadata_dir_identity
    {
        bail!("managed metadata directory changed during remove recovery");
    }
    let gitdir = binding.metadata_dir.join("gitdir");
    let head = binding.metadata_dir.join("HEAD");
    if BoundedRegularReader::identity(&gitdir)? != binding.metadata_gitdir_file_identity
        || BoundedRegularReader::identity(&head)? != binding.metadata_head_file_identity
    {
        bail!("managed metadata file identity changed during remove recovery");
    }
    verify_metadata_branch(&head, &binding.branch)?;
    let backlink = read_git_metadata_path(&gitdir, false)?;
    if backlink.is_relative() {
        // The worktree may already be gone, so validate the exact recorded
        // relative target without following a now-missing destination.
        let expected = relative_links::compute_relative_git_path(
            &binding.metadata_dir,
            &binding.path.join(".git"),
        )?;
        verify_exact_relative_link(&gitdir, false, &expected)?;
    } else if backlink != binding.path.join(".git") {
        bail!("managed metadata gitdir backlink changed during remove recovery");
    }
    Ok(())
}

fn managed_repository_binding(repo: &Repository) -> Result<ManagedRepositoryBinding> {
    let common_dir = fs::canonicalize(repo.commondir()).with_context(|| {
        format!(
            "failed to resolve Git common directory {}",
            repo.commondir().display()
        )
    })?;
    let repository_workdir = repo
        .workdir()
        .context("managed worktrees require a non-bare repository")?;
    let repository_workdir = fs::canonicalize(repository_workdir).with_context(|| {
        format!(
            "failed to resolve repository workdir {}",
            repository_workdir.display()
        )
    })?;
    if common_dir.parent() != Some(repository_workdir.as_path()) || repo.path() != repo.commondir()
    {
        bail!(
            "managed worktree mutation currently requires invocation from the primary worktree with an embedded .git common directory; linked-worktree and --separate-git-dir mutation are refused"
        );
    }
    Ok(ManagedRepositoryBinding {
        common_dir_identity: identity_for_path(&common_dir)?,
        repository_workdir_identity: identity_for_path(&repository_workdir)?,
        common_dir,
        repository_workdir,
    })
}

fn capture_staged_worktree_metadata(
    repository: &ManagedRepositoryBinding,
    name: &str,
    branch: &str,
    staged_path: &Path,
) -> Result<StagedWorktreeMetadata> {
    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_binding = metadata_root.bind_existing_managed_direct_child_directory(name)?;
    let metadata_dir = metadata_binding.path().to_path_buf();
    let worktree_git_file = staged_path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        staged_path,
    )?;
    verify_metadata_branch(&metadata_head_file, branch)?;
    Ok(StagedWorktreeMetadata {
        metadata_dir_identity: metadata_binding.identity().clone(),
        worktree_git_file_identity: BoundedRegularReader::identity(&worktree_git_file)?,
        metadata_gitdir_file_identity: BoundedRegularReader::identity(&metadata_gitdir_file)?,
        metadata_head_file_identity: BoundedRegularReader::identity(&metadata_head_file)?,
        metadata_dir,
    })
}

fn verify_staged_worktree_metadata(
    expected: &StagedWorktreeMetadata,
    repository: &ManagedRepositoryBinding,
    branch: &str,
    current_worktree_path: &Path,
    staging_path: Option<&Path>,
    allow_relative_rewrite: bool,
) -> Result<bool> {
    let metadata_root = SafeRoot::open_existing(repository.common_dir.join("worktrees"))?;
    let name = expected
        .metadata_dir
        .file_name()
        .context("staged metadata directory has no final component")?;
    let metadata_binding = metadata_root.bind_existing_managed_direct_child_directory(name)?;
    if expected.metadata_dir.parent() != Some(metadata_root.path())
        || metadata_binding.path() != expected.metadata_dir
        || metadata_binding.identity() != &expected.metadata_dir_identity
    {
        bail!("staged worktree metadata directory identity changed");
    }
    let worktree_git_file = current_worktree_path.join(".git");
    let metadata_gitdir_file = expected.metadata_dir.join("gitdir");
    let metadata_head_file = expected.metadata_dir.join("HEAD");
    let original_worktree_git =
        BoundedRegularReader::identity(&worktree_git_file)? == expected.worktree_git_file_identity;
    if (!original_worktree_git && !allow_relative_rewrite)
        || BoundedRegularReader::identity(&metadata_head_file)?
            != expected.metadata_head_file_identity
    {
        bail!("staged worktree metadata file identity changed");
    }
    verify_metadata_branch(&metadata_head_file, branch)?;
    let original_metadata_gitdir = BoundedRegularReader::identity(&metadata_gitdir_file)?
        == expected.metadata_gitdir_file_identity;
    if allow_relative_rewrite {
        verify_relative_worktree_common_dir(&expected.metadata_dir, repository)?;
        if original_worktree_git {
            let target = read_git_metadata_path(&worktree_git_file, true)?;
            let resolved = fs::canonicalize(resolve_metadata_path(current_worktree_path, &target))
                .context("failed to resolve pre-rewrite worktree .git link")?;
            if resolved != expected.metadata_dir {
                bail!("worktree .git link content changed before relative rewrite");
            }
        } else {
            let target = relative_links::compute_relative_git_path(
                current_worktree_path,
                &expected.metadata_dir,
            )?;
            verify_exact_relative_link(&worktree_git_file, true, &target)?;
            if fs::canonicalize(current_worktree_path.join(&target))? != expected.metadata_dir {
                bail!("rewritten worktree .git link does not resolve to its recorded metadata");
            }
        }
        if original_metadata_gitdir {
            let target = read_git_metadata_path(&metadata_gitdir_file, false)?;
            let resolved = resolve_metadata_path(&expected.metadata_dir, &target);
            let matches_staging =
                staging_path.is_some_and(|staging| resolved == staging.join(".git"));
            let matches_final =
                fs::canonicalize(&resolved).ok().as_ref() == Some(&worktree_git_file);
            if !matches_staging && !matches_final {
                bail!("metadata gitdir link content changed before relative rewrite");
            }
        } else {
            let target = relative_links::compute_relative_git_path(
                &expected.metadata_dir,
                &worktree_git_file,
            )?;
            verify_exact_relative_link(&metadata_gitdir_file, false, &target)?;
            if fs::canonicalize(expected.metadata_dir.join(&target))? != worktree_git_file {
                bail!("rewritten metadata gitdir link does not resolve to its recorded worktree");
            }
        }
    }
    Ok(original_metadata_gitdir)
}

fn verify_exact_relative_link(path: &Path, worktree_git_file: bool, expected: &str) -> Result<()> {
    let target = read_git_metadata_path(path, worktree_git_file)?;
    let target_text = target.to_str().context("relative Git link is not UTF-8")?;
    if target.is_absolute() || target_text.contains('\\') || target_text != expected {
        bail!("Git link does not match the expected relative POSIX target");
    }
    let bytes = if worktree_git_file {
        relative_links::format_worktree_git_file(expected)?
    } else {
        relative_links::format_metadata_gitdir_file(expected)?
    };
    if BoundedRegularReader::read(path, MAX_WORKTREE_METADATA_BYTES)? != bytes {
        bail!("relative Git link is not in canonical format");
    }
    Ok(())
}

fn verify_relative_worktree_common_dir(
    metadata_dir: &Path,
    repository: &ManagedRepositoryBinding,
) -> Result<()> {
    let target = read_git_metadata_path(&metadata_dir.join("commondir"), false)?;
    let resolved = fs::canonicalize(resolve_metadata_path(metadata_dir, &target))
        .context("failed to resolve relative worktree commondir")?;
    if resolved != repository.common_dir
        || identity_for_path(&resolved)? != repository.common_dir_identity
    {
        bail!("relative worktree commondir does not match the bound repository");
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelativeLinkPublicationPoint {
    BeforeFinalRename,
    AfterFinalRename,
    AfterWorktreeGitRewrite,
    AfterMetadataGitdirRewrite,
}

#[cfg(test)]
thread_local! {
    static RELATIVE_LINK_PUBLICATION_INTERRUPT: std::cell::Cell<Option<RelativeLinkPublicationPoint>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn interrupt_relative_link_publication(point: RelativeLinkPublicationPoint) -> Result<()> {
    RELATIVE_LINK_PUBLICATION_INTERRUPT.with(|pending| {
        if pending.get() == Some(point) {
            pending.set(None);
            bail!("interrupted relative link publication at {point:?}");
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn capture_managed_worktree_binding(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    root: &SafeRoot,
    name: &str,
    branch: &str,
    branch_created_by_mars: bool,
    base_oid: Oid,
    created_branch_oid: Oid,
    created_branch_ref_stamp: Option<BranchRefStamp>,
    created_branch_reflog_first_line: Option<String>,
) -> Result<ManagedWorktreeBinding> {
    root.verify()?;
    let path = fs::canonicalize(root.path().join(name))
        .with_context(|| format!("failed to resolve created worktree path for '{name}'"))?;
    if path.parent() != Some(root.path()) || path.file_name() != Some(OsStr::new(name)) {
        bail!("created worktree path is not a direct child of its managed root");
    }
    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_dir = fs::canonicalize(metadata_parent.join(name))
        .with_context(|| format!("failed to resolve created worktree metadata for '{name}'"))?;
    if metadata_dir.parent() != Some(metadata_root.path())
        || metadata_dir.file_name() != Some(OsStr::new(name))
    {
        bail!("created worktree metadata is not bound beneath the Git common directory");
    }

    let worktree_git_file = path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        &path,
    )?;
    verify_metadata_branch(&metadata_head_file, branch)?;
    let observed_branch = repo
        .find_branch(branch, BranchType::Local)
        .with_context(|| format!("failed to find created branch '{branch}'"))?
        .get()
        .target()
        .with_context(|| format!("created branch '{branch}' has no direct target"))?;
    if observed_branch != created_branch_oid {
        bail!("created branch OID changed while recording worktree binding");
    }

    let (created_branch_ref_stamp, created_branch_reflog_first_line) = if branch_created_by_mars {
        (created_branch_ref_stamp, created_branch_reflog_first_line)
    } else {
        (None, None)
    };

    Ok(ManagedWorktreeBinding {
        name: name.to_string(),
        root: root.path().to_path_buf(),
        root_identity: root.identity().clone(),
        path_identity: identity_for_path(&path)?,
        path,
        metadata_dir_identity: identity_for_path(&metadata_dir)?,
        metadata_dir,
        worktree_git_file_identity: BoundedRegularReader::identity(&worktree_git_file)?,
        metadata_gitdir_file_identity: BoundedRegularReader::identity(&metadata_gitdir_file)?,
        metadata_head_file_identity: BoundedRegularReader::identity(&metadata_head_file)?,
        branch: branch.to_string(),
        branch_created_by_mars,
        base_oid: base_oid.to_string(),
        created_branch_oid: created_branch_oid.to_string(),
        frozen_contract: None,
        created_branch_ref_stamp,
        created_branch_reflog_first_line,
        created_at_unix_nanos: None,
        creation_lock_pending: true,
    })
}

fn verify_managed_worktree_binding(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
    delete_branch: bool,
) -> Result<VerifiedManagedWorktree> {
    if managed_repository_binding(repo)? != *repository {
        bail!("repository identity changed since the managed worktree registry was opened");
    }
    let normalized_name = normalize_agent_id(&binding.name)?;
    if normalized_name != binding.name {
        bail!("managed worktree name is not canonical");
    }
    let root = SafeRoot::open_existing(&binding.root)?;
    if root.identity() != &binding.root_identity {
        bail!(
            "managed worktree root identity changed for '{}'",
            binding.name
        );
    }
    let path = fs::canonicalize(&binding.path)
        .with_context(|| format!("managed worktree path is missing for '{}'", binding.name))?;
    if path != binding.path
        || path.parent() != Some(root.path())
        || path.file_name() != Some(OsStr::new(&binding.name))
        || identity_for_path(&path)? != binding.path_identity
    {
        bail!(
            "managed worktree path binding changed for '{}'; --force cannot bypass this check",
            binding.name
        );
    }

    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_dir = fs::canonicalize(&binding.metadata_dir).with_context(|| {
        format!(
            "managed worktree metadata is missing for '{}'",
            binding.name
        )
    })?;
    if metadata_dir != binding.metadata_dir
        || metadata_dir.parent() != Some(metadata_root.path())
        || metadata_dir.file_name() != Some(OsStr::new(&binding.name))
        || identity_for_path(&metadata_dir)? != binding.metadata_dir_identity
    {
        bail!(
            "managed worktree metadata binding changed for '{}'; --force cannot bypass this check",
            binding.name
        );
    }

    let worktree_git_file = path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    if BoundedRegularReader::identity(&worktree_git_file)? != binding.worktree_git_file_identity
        || BoundedRegularReader::identity(&metadata_gitdir_file)?
            != binding.metadata_gitdir_file_identity
        || BoundedRegularReader::identity(&metadata_head_file)?
            != binding.metadata_head_file_identity
    {
        bail!(
            "managed worktree metadata file identity changed for '{}'; refusing removal",
            binding.name
        );
    }
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        &path,
    )?;
    verify_metadata_branch(&metadata_head_file, &binding.branch)?;

    let branch_oid = repo
        .find_branch(&binding.branch, BranchType::Local)
        .with_context(|| format!("managed branch '{}' is missing", binding.branch))?
        .get()
        .target()
        .with_context(|| format!("managed branch '{}' has no direct target", binding.branch))?;
    let base_oid = Oid::from_str(&binding.base_oid).context("managed base OID is malformed")?;
    let created_oid =
        Oid::from_str(&binding.created_branch_oid).context("managed branch OID is malformed")?;
    if binding.branch_created_by_mars
        && created_oid != base_oid
        && !repo
            .graph_descendant_of(created_oid, base_oid)
            .context("failed to verify create-time branch ancestry")?
    {
        bail!("create-time branch OID is not derived from the recorded base OID");
    }
    if branch_oid != created_oid
        && !repo
            .graph_descendant_of(branch_oid, created_oid)
            .context("failed to verify current managed branch ancestry")?
    {
        bail!(
            "managed branch '{}' was rewritten outside its recorded ancestry; refusing removal",
            binding.branch
        );
    }
    if delete_branch && !binding.branch_created_by_mars {
        bail!(
            "refusing to delete branch '{}' because it predated this managed worktree",
            binding.branch
        );
    }

    Ok(VerifiedManagedWorktree { path, branch_oid })
}

fn verify_gitdir_backlinks(
    worktree_git_file: &Path,
    metadata_dir: &Path,
    metadata_gitdir_file: &Path,
    worktree_path: &Path,
) -> Result<()> {
    let worktree_target = read_git_metadata_path(worktree_git_file, true)?;
    let worktree_target = resolve_metadata_path(worktree_path, &worktree_target);
    let worktree_target = fs::canonicalize(&worktree_target).with_context(|| {
        format!(
            "failed to resolve worktree gitdir backlink {}",
            worktree_target.display()
        )
    })?;
    if worktree_target != metadata_dir {
        bail!("worktree .git file does not point to its recorded metadata directory");
    }

    let metadata_target = read_git_metadata_path(metadata_gitdir_file, false)?;
    let metadata_target = resolve_metadata_path(metadata_dir, &metadata_target);
    let metadata_target = fs::canonicalize(&metadata_target).with_context(|| {
        format!(
            "failed to resolve metadata gitdir backlink {}",
            metadata_target.display()
        )
    })?;
    if metadata_target != worktree_git_file {
        bail!("worktree metadata gitdir does not point back to the recorded .git file");
    }
    Ok(())
}

#[cfg(unix)]
fn read_git_metadata_path(path: &Path, worktree_git_file: bool) -> Result<PathBuf> {
    let mut bytes = BoundedRegularReader::read(path, MAX_WORKTREE_METADATA_BYTES)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if worktree_git_file {
        bytes = bytes
            .strip_prefix(b"gitdir: ")
            .context("worktree .git file has no canonical gitdir prefix")?
            .to_vec();
    }
    if bytes.is_empty() || bytes.iter().any(|byte| matches!(byte, 0 | b'\n' | b'\r')) {
        bail!("Git metadata path is empty or contains an unrepresentable byte");
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

#[cfg(not(unix))]
fn read_git_metadata_path(path: &Path, _worktree_git_file: bool) -> Result<PathBuf> {
    bail!(
        "lossless Git metadata path decoding is unsupported on this platform: {}",
        path.display()
    )
}

fn verify_metadata_branch(head_file: &Path, branch: &str) -> Result<()> {
    let head = BoundedRegularReader::read_utf8(head_file, MAX_WORKTREE_METADATA_BYTES)?;
    let expected = format!("ref: refs/heads/{branch}");
    if head.trim() != expected {
        bail!(
            "managed worktree HEAD binding mismatch: expected '{expected}', observed '{}'",
            head.trim()
        );
    }
    Ok(())
}

fn repository_info(repo: &Repository) -> Result<RepositoryInfo> {
    let path = repo
        .workdir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo.path().to_path_buf());
    repo.find_reference("HEAD")
        .context("failed to inspect repository HEAD backlink")?
        .symbolic_target()
        .context("repository HEAD symbolic target is not valid UTF-8")?;
    let head = match repo.head() {
        Ok(head) => Some(
            head.shorthand()
                .map(ToOwned::to_owned)
                .context("repository HEAD shorthand is not valid UTF-8")?,
        ),
        Err(error) if error.code() == ErrorCode::UnbornBranch => None,
        Err(error) => return Err(error).context("failed to read repository HEAD"),
    };

    Ok(RepositoryInfo {
        path,
        git_dir: repo.path().to_path_buf(),
        head,
    })
}

pub fn normalize_agent_id(agent_id: &str) -> Result<String> {
    let trimmed = agent_id.trim();
    if trimmed.is_empty() {
        bail!("agent id cannot be empty");
    }
    if matches!(trimmed, "." | "..") {
        bail!("agent id cannot be '.' or '..'");
    }
    if trimmed.len() > MAX_AGENT_ID_BYTES {
        bail!("agent id exceeds its {MAX_AGENT_ID_BYTES}-byte limit");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("agent id may only contain ASCII letters, digits, '.', '_' and '-'");
    }

    Ok(trimmed.to_string())
}

fn default_branch_name(name: &str) -> String {
    format!("{DEFAULT_BRANCH_PREFIX}/{name}")
}

fn validate_branch_name(branch_name: &str) -> Result<()> {
    if branch_name.len() > MAX_BRANCH_NAME_BYTES {
        bail!("branch name exceeds its {MAX_BRANCH_NAME_BYTES}-byte limit");
    }
    if !Branch::name_is_valid(branch_name).context("failed to validate branch name")? {
        bail!("branch name is not a valid Git branch: {branch_name}");
    }

    Ok(())
}

fn is_reserved_worktree_root_child(name: impl AsRef<OsStr>) -> bool {
    let name = name.as_ref();
    name.to_string_lossy().starts_with(".mars-")
        || crate::lane_build::is_lane_build_config_directory(name)
}

fn default_worktree_root(repo: &Repository) -> PathBuf {
    let repo_root = repo.workdir().unwrap_or_else(|| repo.path());
    let repo_name = repo_root
        .file_name()
        .and_then(|name| name.to_str())
        .map(sanitize_path_segment)
        .unwrap_or_else(|| "repository".to_string());
    repo_root.join(".mars").join("worktrees").join(repo_name)
}

fn default_worktree_exclude_rule(repo: &Repository) -> Result<String> {
    let root = default_worktree_root(repo);
    let name = root
        .file_name()
        .and_then(OsStr::to_str)
        .context("default root is not UTF-8")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("default worktree group is not a literal Git ignore path");
    }
    Ok(format!("/.mars/worktrees/{name}/"))
}

fn append_default_worktree_exclude(prior: &[u8], rule: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(prior).context("Git exclude file is not UTF-8")?;
    if prior.contains(&0) || prior.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("Git exclude file exceeds its bounded text contract");
    }
    if text.lines().any(|line| line == rule) {
        return Ok(prior.to_vec());
    }
    let newline: &[u8] = if prior.windows(2).any(|bytes| bytes == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut next = prior.to_vec();
    if !next.is_empty() && !next.ends_with(b"\n") {
        next.extend_from_slice(newline);
    }
    next.extend_from_slice(rule.as_bytes());
    next.extend_from_slice(newline);
    if next.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("default worktree exclusion exceeds the Git text file byte limit");
    }
    Ok(next)
}

// Count the prospective exclude along with the same bounded inputs used by
// status. Do not admit an over-budget write and discover it only afterward.
fn validate_default_exclude_text_budget(
    binding: &RepositoryBindingGuard,
    additional_bytes: usize,
    deadline: Instant,
) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "before default exclude budget recount")?;
    let (inputs, _) = validate_bounded_git_text_inputs_bound(binding, deadline, false)?;
    let mut total = inputs
        .info_exclude
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_sub(MARS_STATUS_EXCLUDES.len()) as u64;
    total = total
        .checked_add(additional_bytes as u64)
        .context("Git text byte count overflowed")?;
    ensure_default_exclude_budget(total, deadline)?;
    let inventory = BoundedTreeWalker::walk_bound_with_options_detailed(
        binding.worktree_binding(),
        BoundedTreeWalkLimits {
            max_depth: 128,
            max_entries: MAX_WORKTREE_STATUS_ENTRIES,
            max_path_bytes: MAX_PERSISTED_PATH_BYTES,
            max_total_path_bytes: MAX_WORKTREE_STATUS_OUTPUT_BYTES.saturating_mul(32),
            max_duration: remaining_worktree_status_time(
                deadline,
                "before default exclude budget",
            )?,
            same_device: true,
        },
        crate::safe_state::BoundedTreeWalkOptions {
            stop_at_nested_repositories: true,
        },
        |entry| {
            if entry.relative_path == Path::new(".git")
                || is_bounded_status_runtime_path(&entry.relative_path)
            {
                return Ok(BoundedTreeWalkAction::Skip);
            }
            if entry.kind == BoundedTreeEntryKind::Directory {
                return Ok(BoundedTreeWalkAction::RecordAndDescend);
            }
            if matches!(
                entry.relative_path.file_name().and_then(OsStr::to_str),
                Some(".gitignore" | ".gitmodules")
            ) {
                if !entry.is_safe_regular_file() {
                    bail!("unsafe Git text input");
                }
                return Ok(BoundedTreeWalkAction::Record);
            }
            Ok(BoundedTreeWalkAction::Skip)
        },
    )?;
    for entry in inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == BoundedTreeEntryKind::RegularFile)
    {
        ensure_worktree_status_deadline(deadline, "during default exclude budget recount")?;
        total += binding
            .worktree_binding()
            .read_relative(&entry.relative_path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
            .len() as u64;
        ensure_default_exclude_budget(total, deadline)?;
    }
    for (common, relative) in [
        (false, "config"),
        (true, "config"),
        (true, "config.worktree"),
    ] {
        ensure_worktree_status_deadline(deadline, "between default exclude config reads")?;
        let bytes = if common {
            binding.read_common_relative_optional(
                Path::new(relative),
                MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
            )?
        } else {
            binding
                .read_git_relative_optional(Path::new(relative), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
        };
        total += bytes.as_ref().map_or(0, Vec::len) as u64;
        ensure_default_exclude_budget(total, deadline)?;
    }
    binding.verify_status_generation()
}

fn ensure_default_exclude_budget(total: u64, deadline: Instant) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "during default exclude budget recount")?;
    if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
        bail!("default worktree exclusion exceeds the Git text aggregate byte limit");
    }
    Ok(())
}

// Use Git's pattern engine without changing the operator's exclude file.
// Test each common-exclude negation against an otherwise ignored exact group,
// then test the prospective file against the actual worktree .gitignore inputs.
fn validate_default_exclude_patterns(
    preview: &SafeRoot,
    workdir: &Path,
    prior: &[u8],
    next: &[u8],
    rule: &str,
    runtime: &SafeRoot,
    deadline: Instant,
) -> Result<()> {
    let info = SafeRoot::open_existing(preview.path().join("info"))?;
    let empty = runtime.reserve_direct_child_directory("empty-worktree")?;
    let negations = default_exclude_negation_probe(prior, rule, deadline)?;
    AtomicStateWriter::write_direct(&info, "exclude", &negations)?;
    require_default_group_ignored(preview.path(), empty.path(), rule, runtime, deadline)
        .context("operator Git exclude negation conflicts with the default worktree group")?;
    AtomicStateWriter::write_direct(&info, "exclude", next)?;
    require_default_group_ignored(preview.path(), workdir, rule, runtime, deadline)
}

fn default_exclude_negation_probe(prior: &[u8], rule: &str, deadline: Instant) -> Result<Vec<u8>> {
    ensure_worktree_status_deadline(deadline, "before default exclude negation probe")?;
    let mut probe = format!("{rule}\n").into_bytes();
    for line in std::str::from_utf8(prior)?.lines() {
        ensure_worktree_status_deadline(deadline, "during default exclude negation probe")?;
        if line.starts_with('!') {
            probe.extend_from_slice(line.as_bytes());
            probe.push(b'\n');
        }
    }
    if probe.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("Git negation probe exceeds its text bound");
    }
    Ok(probe)
}

#[derive(Default)]
struct DefaultExcludeLocalConfig {
    ignore_case: Option<bool>,
    worktree_config: Option<bool>,
}

// Admit only literal, single-line syntax before any layered config read.
fn parse_default_exclude_local_config(bytes: &[u8]) -> Result<DefaultExcludeLocalConfig> {
    if bytes.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES || bytes.contains(&0) {
        bail!("default exclusion Git config exceeds its bounded text contract");
    }
    let text = std::str::from_utf8(bytes).context("default exclusion Git config is not UTF-8")?;
    let mut config = DefaultExcludeLocalConfig::default();
    let mut section = String::new();
    for raw in text.lines() {
        let mut quoted = false;
        let mut end = raw.len();
        for (offset, ch) in raw.char_indices() {
            match ch {
                '\\' => bail!("Git config escapes and multiline continuations are not admitted for default exclusion"),
                '"' => quoted = !quoted,
                '#' | ';' if !quoted => { end = offset; break; },
                _ => {},
            }
        }
        if quoted {
            bail!("unclosed Git config quote");
        }
        let line = raw[..end].trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let body = line
                .strip_prefix('[')
                .and_then(|line| line.strip_suffix(']'))
                .context("unadmitted Git config section syntax")?
                .trim();
            let name_end = body
                .find(|ch: char| ch.is_ascii_whitespace() || ch == '.')
                .unwrap_or(body.len());
            let name = &body[..name_end];
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                bail!("unadmitted Git config section name");
            }
            section = name.to_ascii_lowercase();
            if matches!(section.as_str(), "include" | "includeif") {
                bail!("Git config include indirection is not admitted for default exclusion");
            }
            let rest = body[name_end..].trim();
            if !rest.is_empty() {
                if matches!(section.as_str(), "core" | "extensions") {
                    bail!("Git core/extensions subsections are not admitted for default exclusion");
                }
                if !(rest.len() >= 2
                    && rest.starts_with('"')
                    && rest.ends_with('"')
                    && !rest[1..rest.len() - 1].contains('"'))
                {
                    bail!("unadmitted Git config subsection syntax");
                }
            }
            continue;
        }
        if section.is_empty() {
            bail!("Git config key has no admitted section");
        }
        let (key, value) = line
            .split_once('=')
            .map_or((line.trim(), None), |(key, value)| {
                (key.trim(), Some(value.trim()))
            });
        if key.is_empty()
            || !key.as_bytes()[0].is_ascii_alphabetic()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("unadmitted Git config key syntax");
        }
        if section == "core" && key.eq_ignore_ascii_case("excludesfile") {
            bail!("Git core.excludesFile indirection is not admitted for default exclusion");
        }
        let slot = if section == "core" && key.eq_ignore_ascii_case("ignorecase") {
            Some(&mut config.ignore_case)
        } else if section == "extensions" && key.eq_ignore_ascii_case("worktreeconfig") {
            Some(&mut config.worktree_config)
        } else {
            None
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                bail!("duplicate Git config policy key");
            }
            let value = value.unwrap_or("true");
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            *slot = Some(match value.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => true,
                "false" | "no" | "off" | "0" => false,
                _ => bail!("Git config policy boolean is not admitted"),
            });
        }
    }
    Ok(config)
}

fn admitted_default_exclude_ignorecase(common: &[u8], worktree: Option<&[u8]>) -> Result<bool> {
    let common = parse_default_exclude_local_config(common)?;
    let worktree = worktree
        .map(parse_default_exclude_local_config)
        .transpose()?;
    if worktree.is_some() && common.worktree_config != Some(true) {
        bail!("Git config.worktree is not admitted without extensions.worktreeConfig");
    }
    Ok(worktree
        .and_then(|config| config.ignore_case)
        .or(common.ignore_case)
        .unwrap_or(false))
}

// libgit2 drops a negation that has no preceding positive pattern in the same
// file. Native Git must decide the effective cross-file ignore precedence.
fn require_default_group_ignored(
    git_dir: &Path,
    workdir: &Path,
    rule: &str,
    runtime: &SafeRoot,
    deadline: Instant,
) -> Result<()> {
    let git = crate::merge::resolve_trusted_executable("git")?;
    let mut environment = BTreeMap::new();
    for (key, value) in [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
    ] {
        environment.insert(key.to_string(), value.to_string());
    }
    let args = default_group_ignore_args(git_dir, workdir, rule);
    runtime.verify()?;
    let output = run_process(
        ProcessSpec::direct(
            "default worktree Git exclusion",
            git,
            args,
            runtime.path(),
            4096,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(
            remaining_worktree_status_time(deadline, "before default exclude Git check")?
                .min(WORKTREE_STATUS_COMMAND_TIMEOUT),
        ))
        .with_active_session_low_load()
        .with_containment(ContainmentPolicy::TrustedBestEffort),
    )?;
    if output.timed_out || output.stdout.is_truncated() || output.stderr.is_truncated() {
        bail!("default worktree Git exclusion exceeded its time/output bound");
    }
    require_bounded_git_process(&output, BoundedGitIsolation::Trusted)?;
    if !output.status.is_some_and(|status| status.success()) {
        bail!(
            "operator Git ignore configuration leaves the default worktree group visible: {}",
            output.stderr.summarize_chars(512).text
        );
    }
    runtime.verify()
}

fn default_group_ignore_args(git_dir: &Path, workdir: &Path, rule: &str) -> [OsString; 11] {
    [
        // Git otherwise prefixes relative paths with the private runtime cwd.
        OsString::from("-C"),
        workdir.as_os_str().to_owned(),
        OsString::from("--git-dir"),
        git_dir.as_os_str().to_owned(),
        OsString::from("--work-tree"),
        workdir.as_os_str().to_owned(),
        OsString::from("check-ignore"),
        OsString::from("--no-index"),
        OsString::from("--quiet"),
        OsString::from("--"),
        OsString::from(rule.trim_start_matches('/')),
    ]
}

#[cfg(test)]
fn reject_default_exclude_negations(
    preview: &Repository,
    prior: &[u8],
    rule: &str,
    deadline: Instant,
) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "before Git pattern evaluation")?;
    let relative = Path::new(
        rule.strip_prefix('/')
            .context("unanchored default exclude")?,
    );
    for line in std::str::from_utf8(prior)?
        .lines()
        .filter(|line| line.starts_with('!'))
    {
        ensure_worktree_status_deadline(deadline, "between Git pattern evaluations")?;
        preview.clear_ignore_rules()?;
        preview.add_ignore_rule(&format!("{rule}\n{line}\n"))?;
        if !preview.status_should_ignore(relative)? {
            bail!("operator Git exclude negation conflicts with the default worktree group");
        }
        ensure_worktree_status_deadline(deadline, "after Git pattern evaluation")?;
    }
    preview.clear_ignore_rules()?;
    Ok(())
}

fn io_root_error_kind(error: &anyhow::Error) -> Option<ErrorKind> {
    error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
}

fn ensure_optional_common_git_info_directory(common: &SafeRoot) -> Result<SafeRoot> {
    common.verify()?;
    match common.bind_existing_managed_direct_child_directory("info") {
        Ok(reserved) => {
            reserved.verify(common)?;
            let info = SafeRoot::open_existing(reserved.path())?;
            if info.identity() != reserved.identity() {
                bail!("common Git info identity changed while binding it");
            }
            common.verify()?;
            Ok(info)
        }
        Err(error) if io_root_error_kind(&error) == Some(ErrorKind::NotFound) => {
            common.verify()?;
            match common.reserve_direct_child_directory("info") {
                Ok(reserved) => {
                    reserved.verify(common)?;
                    let info = SafeRoot::open_existing(reserved.path())?;
                    if info.identity() != reserved.identity() {
                        bail!("common Git info identity changed while creating it");
                    }
                    common.verify()?;
                    Ok(info)
                }
                Err(error) if io_root_error_kind(&error) == Some(ErrorKind::AlreadyExists) => {
                    common.verify()?;
                    let reserved = common.bind_existing_managed_direct_child_directory("info")?;
                    reserved.verify(common)?;
                    let info = SafeRoot::open_existing(reserved.path())?;
                    if info.identity() != reserved.identity() {
                        bail!(
                            "common Git info identity changed while binding a concurrent directory"
                        );
                    }
                    common.verify()?;
                    Ok(info)
                }
                Err(error) => {
                    Err(error).context("failed to initialize optional common Git info directory")
                }
            }
        }
        Err(error) => Err(error).context("failed to bind common Git info directory"),
    }
}

fn ensure_default_worktree_exclude(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
) -> Result<RegularFileBindingGuard> {
    store.verify_lock(lock)?;
    // Refuse indirection using authenticated, held metadata before libgit2 can
    // open the repository and follow config includes.
    let common = DirectoryBindingGuard::bind(&store.repository.common_dir)?;
    if common.identity() != &store.repository.common_dir_identity
        || common.path().parent() != Some(store.repository.repository_workdir.as_path())
    {
        bail!("default worktree exclusion requires the authenticated primary repository");
    }
    let config = RegularFileBindingGuard::bind(
        common.path().join("config"),
        MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
    )?;
    let worktree_config_path = common.path().join("config.worktree");
    let worktree_config = match fs::symlink_metadata(&worktree_config_path) {
        Ok(_) => Some(RegularFileBindingGuard::bind(
            &worktree_config_path,
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
        )?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("failed to bind Git worktree config"),
    };
    let ignore_case = admitted_default_exclude_ignorecase(
        config.contents(),
        worktree_config
            .as_ref()
            .map(RegularFileBindingGuard::contents),
    )?;
    let verify_config = || -> Result<()> {
        common.verify()?;
        config.verify()?;
        if let Some(config) = &worktree_config {
            config.verify()?;
        } else {
            match fs::symlink_metadata(&worktree_config_path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                _ => bail!("Git worktree config appeared during default exclusion"),
            }
        }
        if common.read_relative(Path::new("config"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
            != config.contents()
            || common
                .read_relative_optional(
                    Path::new("config.worktree"),
                    MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
                )?
                .as_deref()
                != worktree_config
                    .as_ref()
                    .map(RegularFileBindingGuard::contents)
        {
            bail!("Git config changed during default exclusion");
        }
        Ok(())
    };
    verify_config()?;
    let binding = RepositoryBindingGuard::bind(&store.repository.repository_workdir)?;
    verify_config()?;
    if managed_repository_binding(repo)? != store.repository
        || binding.worktree.path() != store.repository.repository_workdir
        || binding.worktree.identity() != &store.repository.repository_workdir_identity
        || binding.common_dir.path() != common.path()
        || binding.common_dir.identity() != common.identity()
        || binding.git_dir.path() != binding.common_dir.path()
    {
        bail!("default worktree exclusion requires the authenticated primary repository");
    }
    let root_bindings = preflight_default_worktree_root(&binding, repo)?;
    let ignore_files = bind_default_ignore_ancestors(&binding)?;
    let ancestor_bytes = ignore_files
        .iter()
        .filter(|(path, _)| path != Path::new(".gitignore"))
        .map(|(_, file)| file.as_ref().map_or(0, |file| file.contents().len()))
        .sum::<usize>();
    common.verify()?;
    binding.common_dir.verify()?;
    let common_root = SafeRoot::open_existing(binding.common_dir.path())?;
    common.verify()?;
    binding.common_dir.verify()?;
    if common_root.identity() != common.identity()
        || common_root.identity() != binding.common_dir.identity()
        || common_root.path() != common.path()
        || common_root.path() != binding.common_dir.path()
    {
        bail!(
            "authenticated common Git directory identity changed while opening a managed SafeRoot"
        );
    }
    let info = ensure_optional_common_git_info_directory(&common_root)?;
    common.verify()?;
    binding.common_dir.verify()?;
    common_root.verify()?;
    let exclude = info.direct_child("exclude")?;
    let old_metadata = match fs::symlink_metadata(&exclude) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("failed to inspect common Git exclude"),
    };
    #[cfg(unix)]
    if old_metadata
        .as_ref()
        .is_some_and(|metadata| metadata.uid() != unsafe { libc::geteuid() })
    {
        bail!("common Git exclude is not owned by the current operator");
    }
    let old = old_metadata
        .as_ref()
        .map(|_| RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES))
        .transpose()?;
    #[cfg(unix)]
    let old_metadata = old
        .as_ref()
        .map(|old| -> Result<fs::Metadata> {
            let metadata = fs::symlink_metadata(&exclude)?;
            old.verify()?;
            #[cfg(unix)]
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o022 != 0
            {
                bail!("common Git exclude ownership or write permissions are unsafe");
            }
            Ok(metadata)
        })
        .transpose()?;
    let prior = binding.read_common_relative_optional(
        Path::new("info/exclude"),
        MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
    )?;
    if prior.as_deref() != old.as_ref().map(RegularFileBindingGuard::contents) {
        bail!("common Git exclude changed while binding it");
    }
    let rule = default_worktree_exclude_rule(repo)?;
    let next = append_default_worktree_exclude(prior.as_deref().unwrap_or_default(), &rule)?;
    let deadline = Instant::now() + WORKTREE_GC_STATUS_TIMEOUT;
    validate_default_exclude_text_budget(
        &binding,
        next.len()
            .saturating_sub(prior.as_ref().map_or(0, Vec::len))
            + ancestor_bytes,
        deadline,
    )?;
    let scratch = store
        .state_root
        .reserve_random_direct_child_directory("mars-exclude-preview")?;
    let result = (|| -> Result<RegularFileBindingGuard> {
        let runtime = SafeRoot::open_existing(scratch.path())?;
        let preview_directory = runtime.reserve_direct_child_directory("git")?;
        let preview = SafeRoot::open_existing(preview_directory.path())?;
        for child in ["objects", "refs", "info"] {
            preview.reserve_direct_child_directory(child)?;
        }
        AtomicStateWriter::write_direct(
            &preview,
            "HEAD",
            b"ref: refs/heads/mars-exclude-preview\n",
        )?;
        AtomicStateWriter::write_direct(
            &preview,
            "config",
            format!(
                "[core]\nrepositoryformatversion = 0\nbare = false\nignorecase = {ignore_case}\n"
            )
            .as_bytes(),
        )?;
        verify_config()?;
        validate_default_exclude_patterns(
            &preview,
            binding.worktree(),
            prior.as_deref().unwrap_or_default(),
            &next,
            &rule,
            &runtime,
            deadline,
        )?;
        let evidence = crate::secure_output::SecureOutputRoot::open_private(scratch.path())?;
        let mut prior_slot = evidence.reserve(OsStr::new("prior-exclude"))?;
        prior_slot.write_bytes_atomic(
            prior.as_deref().unwrap_or_default(),
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize,
        )?;
        let mut next_slot = evidence.reserve(OsStr::new("next-exclude"))?;
        next_slot.write_bytes_atomic(&next, MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?;
        let mut replaced = false;
        let mut installed = None;
        let mut fence = || -> Result<()> {
            store.verify_lock(lock)?;
            verify_config()?;
            binding.verify()?;
            info.verify()?;
            verify_default_worktree_root(&root_bindings, &binding, repo)?;
            verify_default_ignore_ancestors(&binding, &ignore_files)?;
            if !replaced {
                #[cfg(test)]
                run_default_exclude_before_write_hook(&exclude);
                if let Some(old) = &old {
                    old.verify()?;
                } else {
                    info.ensure_direct_child_absent("exclude")?;
                }
                let observed = binding.read_common_relative_optional(
                    Path::new("info/exclude"),
                    MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
                )?;
                if observed != prior
                    || observed.as_deref().unwrap_or_default()
                        != prior_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("operator Git exclude changed before replacement");
                }
                replaced = true;
            } else {
                let new =
                    RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                if new.contents()
                    != next_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("common Git exclude changed after replacement");
                }
                #[cfg(unix)]
                if prior.as_deref() != Some(next.as_slice()) {
                    if let Some(metadata) = &old_metadata {
                        info.bind_owned_direct_child(
                            "exclude",
                            new.identity(),
                            crate::safe_state::DirectChildType::SingleLinkRegularFile,
                        )?
                        .set_permissions_fenced(&info, metadata.permissions().mode() & 0o7777)?;
                    }
                }
                let new =
                    RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                if new.contents()
                    != next_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("common Git exclude changed after replacement");
                }
                validate_default_exclude_text_budget(&binding, ancestor_bytes, deadline)?;
                verify_config()?;
                require_default_group_ignored(
                    binding.common_dir(),
                    binding.worktree(),
                    &rule,
                    &runtime,
                    deadline,
                )?;
                #[cfg(test)]
                run_default_exclude_after_git_hook(binding.worktree());
                store.verify_lock(lock)?;
                verify_config()?;
                info.verify()?;
                verify_default_worktree_root(&root_bindings, &binding, repo)?;
                verify_default_ignore_ancestors(&binding, &ignore_files)?;
                new.verify()?;
                verify_config()?;
                binding.verify()?;
                installed = Some(new);
            }
            Ok(())
        };
        if prior.as_deref() == Some(next.as_slice()) {
            fence()?;
            fence()?;
        } else {
            AtomicStateWriter::write_direct_fenced(&info, "exclude", &next, &mut fence)?;
        }
        installed.context("missing default worktree exclude evidence")
    })();
    scratch.verify(&store.state_root)?;
    if result.is_err() {
        return result.with_context(|| {
            format!(
                "default exclusion refused; inspection evidence retained at {}",
                scratch.path().display()
            )
        });
    }
    remove_direct_child_tree(
        &store.state_root,
        scratch.path().file_name().context("missing preview name")?,
        Some(scratch.identity()),
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )?;
    result
}

// Opening every existing component separately proves ownership and prevents a
// linked or foreign-owned default store from causing an exclude mutation.
fn preflight_default_worktree_root(
    binding: &RepositoryBindingGuard,
    repo: &Repository,
) -> Result<Vec<SafeRoot>> {
    let root = default_worktree_root(repo);
    let relative = root
        .strip_prefix(binding.worktree())
        .context("default worktree root escaped its repository")?;
    let mut path = binding.worktree().to_path_buf();
    let mut held = Vec::new();
    #[cfg(target_os = "linux")]
    let primary_mount = SafeRoot::open_existing(binding.worktree())?.linux_mount_id()?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            bail!("unsafe default root component");
        };
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let root = SafeRoot::open_existing(&path)?;
                if root.identity().device != binding.worktree.identity().device {
                    bail!("default root crosses the repository filesystem");
                }
                #[cfg(target_os = "linux")]
                root.verify_linux_mount_id(primary_mount)?;
                held.push(root);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => break,
            Err(error) => return Err(error).context("failed to preflight default worktree root"),
        }
    }
    binding.verify_status_generation()?;
    Ok(held)
}

fn verify_default_worktree_root(
    held: &[SafeRoot],
    binding: &RepositoryBindingGuard,
    repo: &Repository,
) -> Result<()> {
    for root in held {
        root.verify()?;
    }
    let rebound = preflight_default_worktree_root(binding, repo)?;
    if rebound.len() != held.len()
        || rebound
            .iter()
            .zip(held)
            .any(|(a, b)| a.identity() != b.identity())
    {
        bail!("default worktree root changed before exclude mutation");
    }
    Ok(())
}

type DefaultIgnoreFiles = Vec<(PathBuf, Option<RegularFileBindingGuard>)>;

fn bind_default_ignore_ancestors(binding: &RepositoryBindingGuard) -> Result<DefaultIgnoreFiles> {
    [
        ".gitignore",
        ".mars/.gitignore",
        ".mars/worktrees/.gitignore",
    ]
    .into_iter()
    .map(|relative| {
        let path = binding.worktree().join(relative);
        let file = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let file = RegularFileBindingGuard::bind(path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                std::str::from_utf8(file.contents()).context("Git ignore file is not UTF-8")?;
                Some(file)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("failed to bind default root ignore input"),
        };
        Ok((PathBuf::from(relative), file))
    })
    .collect()
}

fn verify_default_ignore_ancestors(
    binding: &RepositoryBindingGuard,
    files: &[(PathBuf, Option<RegularFileBindingGuard>)],
) -> Result<()> {
    for (relative, file) in files {
        if let Some(file) = file {
            file.verify()?;
        } else {
            match fs::symlink_metadata(binding.worktree().join(relative)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                _ => bail!("default root ignore input appeared during exclusion"),
            }
        }
    }
    binding.verify_status_generation()
}

#[cfg(test)]
type DefaultExcludeBeforeWriteHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    static DEFAULT_EXCLUDE_BEFORE_WRITE_HOOK: std::cell::RefCell<Option<DefaultExcludeBeforeWriteHook>> = const { std::cell::RefCell::new(None) };
    static DEFAULT_EXCLUDE_AFTER_GIT_HOOK: std::cell::RefCell<Option<DefaultExcludeBeforeWriteHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_default_exclude_before_write_hook(path: &Path) {
    DEFAULT_EXCLUDE_BEFORE_WRITE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

#[cfg(test)]
fn run_default_exclude_after_git_hook(path: &Path) {
    DEFAULT_EXCLUDE_AFTER_GIT_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

// Authenticate the pre-repository-local layout without changing creation defaults.
fn legacy_workspace_worktree_root(repo: &Repository) -> PathBuf {
    let repo_root = repo.workdir().unwrap_or_else(|| repo.path());
    let repo_name = repo_root
        .file_name()
        .and_then(|name| name.to_str())
        .map(sanitize_path_segment)
        .unwrap_or_else(|| "repository".to_string());
    repo_root
        .parent()
        .unwrap_or(repo_root)
        .join(".mars")
        .join("worktrees")
        .join(repo_name)
}

fn resolve_metadata_path(metadata_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        metadata_dir.join(path)
    }
}

fn sanitize_path_segment(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn resolve_base_commit<'repo>(
    repo: &'repo Repository,
    base: Option<&str>,
) -> Result<git2::Commit<'repo>> {
    let object = match base {
        Some(base) => repo
            .revparse_single(base)
            .with_context(|| format!("failed to resolve base revision '{base}'"))?,
        None => repo
            .head()
            .context("repository has no committed HEAD; create an initial commit first")?
            .peel(ObjectType::Commit)
            .context("failed to peel HEAD to a commit")?,
    };

    object
        .peel_to_commit()
        .context("base revision does not resolve to a commit")
}

fn create_branch_with_unique_reflog<'repo>(
    repo: &'repo Repository,
    branch_name: &str,
    commit: &git2::Commit<'repo>,
    reflog_message: Option<&str>,
) -> Result<git2::Branch<'repo>> {
    validate_branch_name(branch_name)?;
    let reference_name = format!("refs/heads/{branch_name}");
    // Reject parent/child reference namespace collisions across both loose and
    // packed references (including non-UTF-8 reference names) before opening
    // the raw ref transaction (libgit2's transaction path skips
    // `reference_path_available()`).
    let ref_bytes = reference_name.as_bytes();
    let mut child_prefix_bytes = Vec::with_capacity(ref_bytes.len() + 1);
    child_prefix_bytes.extend_from_slice(ref_bytes);
    child_prefix_bytes.push(b'/');
    for existing in repo.references().with_context(|| {
        format!("failed to enumerate references before creating branch '{branch_name}'")
    })? {
        let existing = existing.with_context(|| {
            format!("failed to read reference while checking namespace for '{branch_name}'")
        })?;
        let existing_bytes = existing.name_bytes();
        let is_ancestor = ref_bytes.len() > existing_bytes.len()
            && ref_bytes.starts_with(existing_bytes)
            && ref_bytes[existing_bytes.len()] == b'/';
        if existing_bytes == ref_bytes
            || existing_bytes.starts_with(&child_prefix_bytes)
            || is_ancestor
        {
            bail!(
                "branch '{branch_name}' conflicts with existing reference '{}'",
                String::from_utf8_lossy(existing_bytes)
            );
        }
    }
    let mut tx = repo
        .transaction()
        .with_context(|| format!("failed to start ref transaction for branch '{branch_name}'"))?;
    tx.lock_ref(&reference_name)
        .with_context(|| format!("failed to lock branch '{branch_name}' for creation"))?;
    match repo.find_reference(&reference_name) {
        Ok(_) => bail!("branch '{branch_name}' already exists"),
        Err(error) if error.code() == ErrorCode::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!("failed to inspect branch '{branch_name}' before creation")
            });
        }
    }
    let sig = repo
        .signature()
        .or_else(|_| git2::Signature::now("MARS", "mars@local"))
        .context("failed to build signature for MARS branch creation reflog")?;
    let msg = reflog_message.unwrap_or("branch: Created by MARS");
    tx.set_target(&reference_name, commit.id(), Some(&sig), msg)
        .with_context(|| format!("failed to stage creation of branch '{branch_name}'"))?;
    tx.commit()
        .with_context(|| format!("failed to commit creation of branch '{branch_name}'"))?;
    repo.find_branch(branch_name, BranchType::Local)
        .with_context(|| format!("failed to open newly created branch '{branch_name}'"))
}

fn ensure_branch<'repo>(
    repo: &'repo Repository,
    branch_name: &str,
    commit: &git2::Commit<'repo>,
    creation_reflog_message: Option<&str>,
) -> Result<(git2::Branch<'repo>, bool)> {
    match repo.find_branch(branch_name, BranchType::Local) {
        Ok(branch) => Ok((branch, false)),
        Err(error) if error.code() == ErrorCode::NotFound => {
            create_branch_with_unique_reflog(repo, branch_name, commit, creation_reflog_message)
                .map(|branch| (branch, true))
        }
        Err(error) => Err(error).with_context(|| format!("failed to open branch '{branch_name}'")),
    }
}

fn ensure_branch_for_creation<'repo>(
    repo: &'repo Repository,
    branch_name: &str,
    commit: &git2::Commit<'repo>,
    creation_policy: WorktreeCreationPolicy,
    creation_reflog_message: Option<&str>,
) -> Result<(git2::Branch<'repo>, bool)> {
    match creation_policy {
        WorktreeCreationPolicy::Standard => {
            ensure_branch(repo, branch_name, commit, creation_reflog_message)
        }
        WorktreeCreationPolicy::NeutralFresh { .. } => {
            create_branch_with_unique_reflog(repo, branch_name, commit, creation_reflog_message)
                .map(|branch| (branch, true))
                .with_context(|| {
                    format!("failed to create fresh neutral worktree branch '{branch_name}'")
                })
        }
    }
}

fn find_worktree(repo: &Repository, name: &str) -> Result<Option<git2::Worktree>> {
    match repo.find_worktree(name) {
        Ok(worktree) => Ok(Some(worktree)),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to inspect worktree '{name}'")),
    }
}

#[cfg(not(test))]
fn ensure_clean_worktree(_path: &Path) -> Result<()> {
    bail!(
        "effectful worktree cleanliness decisions are unsupported without a capability-bound repository input"
    )
}

#[cfg(test)]
fn ensure_clean_worktree(path: &Path) -> Result<()> {
    if !bounded_worktree_is_clean(
        path,
        MAX_WORKTREE_STATUS_ENTRIES,
        MAX_WORKTREE_STATUS_OUTPUT_BYTES,
        WORKTREE_STATUS_TIMEOUT,
    )? {
        bail!("worktree is dirty; rerun with --force to remove it anyway");
    }
    Ok(())
}

#[derive(Debug)]
enum GitAssociationMarker {
    Directory(DirectoryBindingGuard),
    File(Box<RegularFileBindingGuard>),
}

impl GitAssociationMarker {
    fn bind(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path).with_context(|| {
            format!(
                "failed to inspect Git association marker {}",
                path.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            bail!(
                "Git association marker must not be a symbolic link: {}",
                path.display()
            );
        }
        if metadata.is_dir() {
            return DirectoryBindingGuard::bind(path).map(Self::Directory);
        }
        if metadata.is_file() {
            return RegularFileBindingGuard::bind(path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)
                .map(|binding| Self::File(Box::new(binding)));
        }
        bail!(
            "Git association marker has an unsupported file type: {}",
            path.display()
        )
    }

    fn verify(&self) -> Result<()> {
        match self {
            Self::Directory(binding) => {
                if identity_for_path(binding.path())? != *binding.identity() {
                    bail!("Git directory association marker changed");
                }
                Ok(())
            }
            Self::File(binding) => binding.verify(),
        }
    }
}

/// Binds the complete repository pathname association, including the
/// worktree `.git` marker and an optional linked-worktree `commondir` file.
/// Reopening the repository must resolve to the exact held Git and common
/// directories before any security decision may be accepted.
#[derive(Debug)]
pub(crate) struct RepositoryBindingGuard {
    worktree: DirectoryBindingGuard,
    git_marker: GitAssociationMarker,
    git_dir: DirectoryBindingGuard,
    common_dir: DirectoryBindingGuard,
    objects_dir: DirectoryBindingGuard,
    commondir_marker: Option<RegularFileBindingGuard>,
}

impl RepositoryBindingGuard {
    pub(crate) fn bind(path: &Path) -> Result<Self> {
        let worktree =
            DirectoryBindingGuard::bind(path).context("failed to bind repository worktree")?;
        let git_marker = GitAssociationMarker::bind(&worktree.path().join(".git"))?;
        let repository = crate::git_repository::open(worktree.path()).with_context(|| {
            format!(
                "failed to open bound repository {}",
                worktree.path().display()
            )
        })?;
        let repository_worktree = repository
            .workdir()
            .context("repository binding requires a non-bare worktree")?;
        if identity_for_path(repository_worktree)? != *worktree.identity() {
            bail!("Git repository worktree does not match the bound worktree directory");
        }
        let git_dir = DirectoryBindingGuard::bind(repository.path())?;
        let common_dir = DirectoryBindingGuard::bind(repository.commondir())?;
        let objects_dir = DirectoryBindingGuard::bind(repository.commondir().join("objects"))?;
        let commondir_path = git_dir.path().join("commondir");
        let commondir_marker = match fs::symlink_metadata(&commondir_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => Some(
                RegularFileBindingGuard::bind(&commondir_path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?,
            ),
            Ok(_) => bail!(
                "Git commondir association marker has an unsupported file type: {}",
                commondir_path.display()
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect Git commondir marker {}",
                        commondir_path.display()
                    )
                })
            }
        };
        let binding = Self {
            worktree,
            git_marker,
            git_dir,
            common_dir,
            objects_dir,
            commondir_marker,
        };
        binding.verify()?;
        Ok(binding)
    }

    pub(crate) fn worktree(&self) -> &Path {
        self.worktree.path()
    }

    pub(crate) fn worktree_binding(&self) -> &DirectoryBindingGuard {
        &self.worktree
    }

    pub(crate) fn git_dir(&self) -> &Path {
        self.git_dir.path()
    }

    pub(crate) fn common_dir(&self) -> &Path {
        self.common_dir.path()
    }

    pub(crate) fn read_git_relative(&self, relative: &Path, max_bytes: u64) -> Result<Vec<u8>> {
        self.git_dir.read_relative(relative, max_bytes)
    }

    pub(crate) fn read_git_relative_optional(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.git_dir.read_relative_optional(relative, max_bytes)
    }

    pub(crate) fn read_common_relative_optional(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.common_dir.read_relative_optional(relative, max_bytes)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.worktree
            .verify()
            .context("repository worktree changed")?;
        self.git_marker
            .verify()
            .context("repository .git association changed")?;
        if identity_for_path(self.git_dir.path())? != *self.git_dir.identity()
            || identity_for_path(self.common_dir.path())? != *self.common_dir.identity()
            || identity_for_path(self.objects_dir.path())? != *self.objects_dir.identity()
        {
            bail!("repository Git directory association changed");
        }
        let commondir_path = self.git_dir.path().join("commondir");
        match &self.commondir_marker {
            Some(binding) => binding
                .verify()
                .context("repository commondir association changed")?,
            None => match fs::symlink_metadata(&commondir_path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) => bail!("repository commondir association appeared during operation"),
                Err(error) => return Err(error).context("failed to recheck repository commondir"),
            },
        }
        let reopened = crate::git_repository::open(self.worktree.path())
            .context("failed to reopen bound repository association")?;
        let reopened_worktree = reopened
            .workdir()
            .context("reopened repository is unexpectedly bare")?;
        if identity_for_path(reopened_worktree)? != *self.worktree.identity()
            || identity_for_path(reopened.path())? != *self.git_dir.identity()
            || identity_for_path(reopened.commondir())? != *self.common_dir.identity()
            || identity_for_path(reopened.commondir().join("objects"))?
                != *self.objects_dir.identity()
        {
            bail!("repository pathname association resolved to different filesystem objects");
        }
        self.git_marker
            .verify()
            .context("repository .git association changed after reopen")?;
        if let Some(binding) = &self.commondir_marker {
            binding
                .verify()
                .context("repository commondir association changed after reopen")?;
        }
        Ok(())
    }

    pub(crate) fn verify_status_generation(&self) -> Result<()> {
        self.worktree.verify()?;
        self.git_dir.verify()?;
        self.common_dir.verify()?;
        self.objects_dir.verify()?;
        self.git_marker.verify()?;
        if let Some(binding) = &self.commondir_marker {
            binding.verify()?;
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl RepositoryCleanlinessCapability {
    fn capture(manager: &WorktreeManager) -> Result<Self> {
        let repository_handle = manager.open_repository()?;
        let repository = managed_repository_binding(&repository_handle)?;
        let capability = Self { repository };
        capability.require_clean_for_manager(manager)?;
        Ok(capability)
    }

    fn require_clean_for_manager(&self, manager: &WorktreeManager) -> Result<()> {
        let repository_handle = manager.open_repository()?;
        let repository = managed_repository_binding(&repository_handle)?;
        self.require_clean_for_repository(&repository)
    }

    fn require_clean_for_repository(&self, repository: &ManagedRepositoryBinding) -> Result<()> {
        if repository != &self.repository {
            bail!("repository cleanliness capability belongs to a different managed repository");
        }
        let binding = RepositoryBindingGuard::bind(&repository.repository_workdir)
            .context("failed to rebind managed repository cleanliness capability")?;
        Self::verify_primary_association(repository, &binding)?;
        require_bound_repository_clean(&binding, "primary repository", None)?;
        Self::verify_primary_association(repository, &binding)
    }

    fn require_clean_related_worktree(
        &self,
        path: &Path,
        staging_root: Option<&Path>,
    ) -> Result<()> {
        let primary = RepositoryBindingGuard::bind(&self.repository.repository_workdir)
            .context("failed to rebind managed repository cleanliness capability")?;
        Self::verify_primary_association(&self.repository, &primary)?;
        let worktree = RepositoryBindingGuard::bind(path)
            .context("failed to bind created managed worktree cleanliness")?;
        if worktree.common_dir.path() != self.repository.common_dir
            || worktree.common_dir.identity() != &self.repository.common_dir_identity
        {
            bail!(
                "created managed worktree does not belong to the repository cleanliness capability"
            );
        }
        require_bound_repository_clean(&worktree, "created managed worktree", staging_root)?;
        primary.verify()?;
        Self::verify_primary_association(&self.repository, &primary)
    }

    fn verify_primary_association(
        repository: &ManagedRepositoryBinding,
        binding: &RepositoryBindingGuard,
    ) -> Result<()> {
        binding.verify()?;
        if binding.worktree.path() != repository.repository_workdir
            || binding.worktree.identity() != &repository.repository_workdir_identity
            || binding.git_dir.path() != repository.common_dir
            || binding.git_dir.identity() != &repository.common_dir_identity
            || binding.common_dir.path() != repository.common_dir
            || binding.common_dir.identity() != &repository.common_dir_identity
        {
            bail!("repository cleanliness capability binding no longer matches its repository");
        }
        Ok(())
    }
}

impl CreationCleanliness<'_> {
    fn require_clean_for_repository(&self, repository: &ManagedRepositoryBinding) -> Result<()> {
        match self {
            Self::Bound(cleanliness) => cleanliness.require_clean_for_repository(repository),
            Self::Snapshot(record) => {
                let primary = RepositoryBindingGuard::bind(&repository.repository_workdir)?;
                RepositoryCleanlinessCapability::verify_primary_association(repository, &primary)?;
                base_snapshot::ensure_primary_snapshot_undiverged(primary.worktree.path(), record)?;
                RepositoryCleanlinessCapability::verify_primary_association(repository, &primary)
            }
            Self::NonpublishableSimulation => Ok(()),
            #[cfg(test)]
            Self::TestOnly => Ok(()),
        }
    }

    fn require_clean_related_worktree(
        &self,
        path: &Path,
        staging_root: Option<&Path>,
    ) -> Result<()> {
        match self {
            Self::Bound(cleanliness) => {
                cleanliness.require_clean_related_worktree(path, staging_root)
            }
            Self::Snapshot(_) => require_bound_repository_clean(
                &RepositoryBindingGuard::bind(path)?,
                "snapshot managed worktree",
                staging_root,
            ),
            Self::NonpublishableSimulation => Ok(()),
            #[cfg(test)]
            Self::TestOnly => Ok(()),
        }
    }
}

impl WorktreeManager {
    pub(crate) fn create_with_primary_base_snapshot_and_incarnation(
        &self,
        mut options: WorktreeCreateOptions,
        record: &base_snapshot::PrimaryBaseSnapshotRecord,
    ) -> Result<(WorktreeRecord, ManagedWorktreeIncarnationBinding)> {
        let base = record.commit_oid()?.to_string();
        if options.branch.is_some() || options.base.as_ref().is_some_and(|oid| oid != &base) {
            bail!("snapshot worktree creation requires its own branch and recorded snapshot base");
        }
        options.base = Some(base);
        self.create_disabled_legacy_with_incarnation(
            options,
            CreationCleanliness::Snapshot(record),
            WorktreeCreationPolicy::Standard,
        )
    }
}

#[derive(Debug)]
pub(crate) struct ConfirmedDirtyRepositoryError {
    label: &'static str,
    path_count: usize,
    sample: Vec<String>,
}

impl ConfirmedDirtyRepositoryError {
    fn new(label: &'static str, mut dirty: BoundedStatusPathRecords) -> Self {
        const MAX_SAMPLE_PATHS: usize = 5;
        const MAX_PATH_CHARS: usize = 80;

        // The status parser has already validated that these paths are repository-relative.
        dirty.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        dirty.dedup_by(|(left, _), (right, _)| left == right);
        let sample = dirty
            .iter()
            .take(MAX_SAMPLE_PATHS)
            .map(|(path, _)| {
                let text = path.to_string_lossy();
                let mut chars = text.chars();
                let mut prefix: String = chars.by_ref().take(MAX_PATH_CHARS).collect();
                if chars.next().is_some() {
                    prefix.push('…');
                }
                format!("{prefix:?}")
            })
            .collect();
        Self {
            label,
            path_count: dirty.len(),
            sample,
        }
    }
}

impl std::fmt::Display for ConfirmedDirtyRepositoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path_noun = if self.path_count == 1 {
            "path"
        } else {
            "paths"
        };
        write!(
            f,
            "{} is dirty; managed worktree creation requires clean repository state. {} dirty {path_noun}: {}",
            self.label,
            self.path_count,
            self.sample.join(", "),
        )?;
        let omitted = self.path_count - self.sample.len();
        if omitted > 0 {
            write!(f, " (+{omitted} more)")?;
        }
        if self.label == "primary repository" {
            f.write_str(
                ". Commit uncommitted changes on a task branch or set them aside before retrying.",
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfirmedDirtyRepositoryError {}

#[cfg(test)]
pub(crate) use tests::confirmed_dirty_primary_error_for_test;

fn require_bound_repository_clean(
    binding: &RepositoryBindingGuard,
    label: &'static str,
    staging_root: Option<&Path>,
) -> Result<()> {
    let (dirty, _, _) = bounded_repository_status_paths_bound_for_checkout(
        binding,
        MAX_WORKTREE_STATUS_ENTRIES,
        MAX_WORKTREE_STATUS_OUTPUT_BYTES,
        WORKTREE_GC_STATUS_TIMEOUT,
        staging_root,
    )?;
    if !dirty.is_empty() {
        return Err(ConfirmedDirtyRepositoryError::new(label, dirty).into());
    }
    binding.verify()
}

#[cfg(test)]
fn bounded_worktree_is_clean(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<bool> {
    Ok(
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
            .status
            .is_empty(),
    )
}

/// Returns a fail-closed, output-bounded Git porcelain status snapshot.  Git
/// runs as a killable trusted subprocess instead of in an in-process libgit2
/// call whose wall-clock work cannot be interrupted. Inventory and repository
/// map scans use process-group ownership so they function without a delegated
/// user-systemd session. Live GC dirtiness prefers verified containment and
/// falls back to the same trusted path when a delegated user manager is
/// absent, so Fake completion-hook reaping can finish on GitHub runners.
pub(crate) fn bounded_repository_status_paths(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    let binding = RepositoryBindingGuard::bind(path)?;
    bounded_repository_status_paths_bound(&binding, max_entries, max_output_bytes, timeout)
}

fn bounded_repository_gc_status_paths(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    bounded_repository_gc_status_paths_with_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Verified,
    )
}

fn bounded_repository_gc_status_paths_trusted(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    bounded_repository_gc_status_paths_with_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Trusted,
    )
}

fn bounded_repository_gc_status_paths_with_isolation(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    isolation: BoundedGitIsolation,
) -> Result<BoundedStatusPathRecords> {
    let binding = RepositoryBindingGuard::bind(path)?;
    binding.verify()?;
    let records = match isolation {
        BoundedGitIsolation::Verified => {
            bounded_worktree_records_with_ignored(path, max_entries, max_output_bytes, timeout)?
        }
        BoundedGitIsolation::Trusted => bounded_worktree_records_with_ignored_trusted(
            path,
            max_entries,
            max_output_bytes,
            timeout,
        )?,
    };
    let mut merged = parse_porcelain_v1_z(&records.status, max_entries)?
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let ignored = parse_nul_paths(&records.ignored, max_entries)?;
    for path in ignored {
        if is_bounded_status_runtime_path(&path) {
            continue;
        }
        merged.entry(path).or_insert([b'?', b'?']);
        if merged.len() > max_entries {
            bail!("bounded GC status exceeded its combined parsed entry limit");
        }
    }
    binding.verify()?;
    Ok(merged.into_iter().collect())
}

type BoundedStatusPathRecords = Vec<(PathBuf, [u8; 2])>;

pub(crate) fn bounded_repository_status_paths_bound(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    let (paths, _, _) = bounded_repository_status_paths_bound_with_process_wait(
        binding,
        max_entries,
        max_output_bytes,
        timeout,
    )?;
    Ok(paths)
}

pub(crate) fn bounded_repository_status_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    bounded_repository_status_paths_bound_for_checkout(
        binding,
        max_entries,
        max_output_bytes,
        timeout,
        None,
    )
}

fn bounded_repository_status_paths_bound_for_checkout(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    staging_root: Option<&Path>,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    binding.verify()?;
    let records = bounded_worktree_records(
        binding.worktree(),
        max_entries,
        max_output_bytes,
        timeout,
        staging_root,
    )?;
    binding.verify()?;
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

pub(crate) fn bounded_repository_map_status_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    supervisor: bool,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    binding.verify()?;
    let path = binding.worktree();
    let records = if supervisor && bounded_status_external_context(path)?.is_some() {
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
    } else {
        bounded_worktree_records_trusted(path, max_entries, max_output_bytes, timeout)?
    };
    binding.verify()?;
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

/// Trusted bounded Git status whose metadata validation walk records
/// permission-denied directories instead of failing. The fourth tuple element
/// lists those worktree-relative directory paths, deduplicated and sorted.
pub(crate) fn bounded_repository_status_paths_bound_with_process_wait_trusted_allowing_unreadable(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(BoundedStatusPathRecords, Duration, Duration, Vec<PathBuf>)> {
    binding.verify()?;
    let records = bounded_worktree_records_trusted_allowing_unreadable(
        binding.worktree(),
        max_entries,
        max_output_bytes,
        timeout,
    )?;
    binding.verify()?;
    let mut unreadable_directories = records.unreadable_directories;
    unreadable_directories.sort();
    unreadable_directories.dedup();
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
        unreadable_directories,
    ))
}

pub(crate) fn bounded_repository_visible_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(Vec<PathBuf>, Duration, Duration)> {
    binding.verify()?;
    let path = binding.worktree();
    let records = if bounded_status_external_context(path)?.is_some() {
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
    } else {
        bounded_worktree_records_trusted(path, max_entries, max_output_bytes, timeout)?
    };
    binding.verify()?;
    Ok((
        parse_nul_paths(&records.visible, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

struct BoundedWorktreeRecords {
    visible: Vec<u8>,
    status: Vec<u8>,
    ignored: Vec<u8>,
    process_queue_wait: Duration,
    cleanup_elapsed: Duration,
    /// Worktree-relative paths of directories the Git text prevalidation walk
    /// could not open or list because of a permission error. Only the
    /// allow-unreadable status mode populates this; it stays empty otherwise.
    unreadable_directories: Vec<PathBuf>,
}
