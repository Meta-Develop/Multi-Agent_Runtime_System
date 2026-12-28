//! Assignment fitness retained across initial dispatch, retries and history projection.

use super::*;
use crate::selection::AssignmentShapeIdentity;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::supervise) struct AssignmentSelectionShapes {
    entries: BTreeMap<String, (AgentRole, Option<ValidatedAssignmentShape>)>,
    top_level_assignment_ids: Vec<String>,
    top_level_assignments: BTreeSet<String>,
    nested_worker_parents: BTreeSet<String>,
    nested_workers_by_parent: BTreeMap<String, BTreeSet<String>>,
    researcher_source_input_assignments: BTreeSet<String>,
    pub(in crate::supervise) contract_revision: bool,
    schedule: Vec<AssignmentScheduleEntry>,
}

impl AssignmentSelectionShapes {
    pub(in crate::supervise) fn validate(
        plan: &SupervisorPlan,
        schedule: &[AssignmentScheduleEntry],
        frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
    ) -> Result<Self> {
        let mut top_level_assignment_ids = Vec::with_capacity(plan.assignments.len());
        let mut top_level_assignments = BTreeSet::new();
        let mut nested_workers_by_parent = BTreeMap::<String, BTreeSet<String>>::new();
        for assignment in &plan.assignments {
            top_level_assignment_ids.push(assignment.id.clone());
            if !top_level_assignments.insert(assignment.id.clone()) {
                bail!("assignment selection shapes repeat a top-level assignment identity");
            }
            if assignment.role == AgentRole::ChildOrchestrator {
                let workers = nested_workers_by_parent
                    .entry(assignment.id.clone())
                    .or_default();
                for worker in &assignment.worker_assignments {
                    if worker.role == AgentRole::Worker {
                        workers.insert(worker.id.clone());
                    }
                }
            }
        }
        // Legacy plans retain their assessed fallback and never gain an exact
        // assignment identity. Unassessed legacy input remains Unknown, while
        // still enforcing top-level and parent-qualified nested membership.
        if plan
            .assignments
            .iter()
            .all(|assignment| assignment.assignment_shape.is_none())
        {
            return Ok(Self {
                top_level_assignment_ids,
                top_level_assignments,
                nested_workers_by_parent,
                ..Self::default()
            });
        }
        let mut entries = BTreeMap::new();
        let mut nested_worker_parents = BTreeSet::new();
        for (index, assignment) in plan.assignments.iter().enumerate() {
            let shape = assignment
                .assignment_shape
                .as_ref()
                .map(|declaration| {
                    declaration.validate(
                        plan,
                        index,
                        schedule,
                        frozen.context("assignment shape requires its frozen routing policy")?,
                    )
                })
                .transpose()?;
            if entries
                .insert(assignment.id.clone(), (assignment.role, shape))
                .is_some()
            {
                bail!("assignment shape repeats an assignment identity");
            }
            if assignment.role == AgentRole::ChildOrchestrator
                && assignment
                    .worker_assignments
                    .iter()
                    .any(|worker| worker.role == AgentRole::Worker)
            {
                nested_worker_parents.insert(assignment.id.clone());
            }
        }
        Ok(Self {
            entries,
            top_level_assignment_ids,
            top_level_assignments,
            nested_worker_parents,
            nested_workers_by_parent,
            researcher_source_input_assignments: BTreeSet::new(),
            contract_revision: false,
            schedule: schedule.to_vec(),
        })
    }

    pub(in crate::supervise) fn has_registered_top_level_assignments(&self) -> bool {
        !self.top_level_assignments.is_empty()
    }

    pub(in crate::supervise) fn has_top_level_assignment(&self, assignment_id: &str) -> bool {
        self.top_level_assignments.contains(assignment_id)
    }

    pub(in crate::supervise) fn top_level_assignment_id_at(&self, index: usize) -> Option<&str> {
        self.top_level_assignment_ids.get(index).map(String::as_str)
    }

    pub(in crate::supervise) fn register_dynamic_assignment(
        &mut self,
        assignment: &OrchestratorAssignment,
        entry: AssignmentScheduleEntry,
    ) -> Result<()> {
        if !self.top_level_assignments.insert(assignment.id.clone()) {
            bail!(
                "dynamic assignment '{}' collides with an existing assignment selection shape",
                assignment.id
            );
        }
        self.top_level_assignment_ids.push(assignment.id.clone());
        if assignment.role == AgentRole::ChildOrchestrator {
            let workers = self
                .nested_workers_by_parent
                .entry(assignment.id.clone())
                .or_default();
            for worker in &assignment.worker_assignments {
                if worker.role == AgentRole::Worker {
                    workers.insert(worker.id.clone());
                }
            }
            if assignment
                .worker_assignments
                .iter()
                .any(|worker| worker.role == AgentRole::Worker)
                && !self.entries.is_empty()
            {
                self.nested_worker_parents.insert(assignment.id.clone());
            }
        }
        if !self.entries.is_empty() {
            self.entries
                .insert(assignment.id.clone(), (assignment.role, None));
            self.schedule.push(entry);
        }
        Ok(())
    }

    pub(in crate::supervise) fn is_nested_worker_of(
        &self,
        parent_id: &str,
        worker_id: &str,
    ) -> bool {
        self.nested_workers_by_parent
            .get(parent_id)
            .is_some_and(|workers| workers.contains(worker_id))
    }

    fn projected_nested_shape(
        &self,
        parent_id: &str,
        worker_id: &str,
    ) -> Result<Option<(TaskProfile, AssignmentShapeIdentity)>> {
        let Some((profile, parent_shape)) = self.projected_shape(parent_id, AgentRole::Worker)
        else {
            return Ok(None);
        };
        // The validated parent declaration binds the complete ordered Worker
        // set, including every instruction and scope. The Worker ID selects
        // exactly one member and prevents history from crossing sibling scopes.
        let input = serde_json::to_vec(&("nested_worker", parent_shape, worker_id))?;
        let identity =
            AssignmentShapeIdentity::v1(crate::artifacts::state_auth::sha256_hex(&input))
                .map_err(anyhow::Error::msg)?;
        Ok(Some((profile, identity)))
    }

    pub(in crate::supervise) fn with_researcher_source_inputs(
        mut self,
        source_inputs: &BTreeMap<
            String,
            Vec<crate::external_agent::researcher_inputs::ResearcherSourceInput>,
        >,
    ) -> Self {
        self.researcher_source_input_assignments = source_inputs
            .iter()
            .filter(|(_, inputs)| !inputs.is_empty())
            .map(|(assignment_id, _)| assignment_id.clone())
            .collect();
        self
    }

    pub(in crate::supervise) fn has_any_researcher_source_inputs(&self) -> bool {
        !self.researcher_source_input_assignments.is_empty()
    }

    pub(in crate::supervise) fn assignment_has_researcher_source_inputs(
        &self,
        assignment_id: &str,
    ) -> bool {
        self.researcher_source_input_assignments
            .contains(assignment_id)
    }

    fn projected_shape(
        &self,
        assignment_id: &str,
        role: AgentRole,
    ) -> Option<(TaskProfile, &AssignmentShapeIdentity)> {
        let (assignment_role, shape) = self.entries.get(assignment_id)?;
        let shape = shape.as_ref()?;
        let profile = if *assignment_role == role {
            shape.profile().clone()
        } else if role == AgentRole::Worker && self.nested_worker_parents.contains(assignment_id) {
            // Nested work keeps terminal authority and its intrinsic minimums.
            // The enclosing declaration binds all nested inputs and raises bounds.
            let mut profile = task_profile_for_role(role);
            profile.risk = profile.risk.max(shape.profile().risk);
            profile.boundedness = profile.boundedness.max(shape.profile().boundedness);
            profile.context = profile.context.max(shape.profile().context);
            profile.horizon = profile.horizon.max(shape.profile().horizon);
            profile
        } else {
            return None;
        };
        Some((profile, shape.identity()))
    }

    // Preflight must cover every reachable assignment of a role. It does not
    // stamp an exact identity onto a role-wide decision.
    pub(in crate::supervise) fn role_profile(
        &self,
        plan: &SupervisorPlan,
        role: AgentRole,
    ) -> Result<Option<TaskProfile>> {
        if matches!(
            role,
            AgentRole::Supervisor | AgentRole::GateClassifier | AgentRole::Auditor
        ) && self.entries.values().any(|(_, shape)| shape.is_some())
        {
            return Ok(Some(task_profile_for_role(role)));
        }
        let mut combined: Option<TaskProfile> = None;
        for assignment in &plan.assignments {
            let Some((profile, _)) = self.projected_shape(&assignment.id, role) else {
                continue;
            };
            if let Some(combined) = combined.as_mut() {
                if combined.authority_role != profile.authority_role {
                    combined.authority_role = AuthorityRole::UnknownJudgment;
                }
                combined.risk = combined.risk.max(profile.risk);
                combined.boundedness = combined.boundedness.max(profile.boundedness);
                combined.context = combined.context.max(profile.context);
                combined.horizon = combined.horizon.max(profile.horizon);
            } else {
                combined = Some(profile);
            }
        }
        Ok(combined)
    }

    #[cfg(test)]
    pub(in crate::supervise) fn bind_input(
        &self,
        assignment_id: &str,
        role: AgentRole,
        input: &mut SelectionInput,
    ) -> Result<()> {
        self.bind_input_with_parent(assignment_id, None, role, input)
    }

    pub(in crate::supervise) fn bind_input_with_parent(
        &self,
        assignment_id: &str,
        nested_parent_id: Option<&str>,
        role: AgentRole,
        input: &mut SelectionInput,
    ) -> Result<()> {
        input.assignment_shape_identity = None;
        if let Some(parent_id) = nested_parent_id {
            if self.has_registered_top_level_assignments()
                && (role != AgentRole::Worker
                    || !self.is_nested_worker_of(parent_id, assignment_id))
            {
                bail!(
                    "nested worker '{}' is not registered under parent assignment '{}'",
                    assignment_id,
                    parent_id
                );
            }
        }
        if self.entries.is_empty() {
            return Ok(());
        }
        let shape_owner = match nested_parent_id {
            Some(parent_id)
                if role == AgentRole::Worker
                    && self.is_nested_worker_of(parent_id, assignment_id) =>
            {
                if let Some((profile, identity)) =
                    self.projected_nested_shape(parent_id, assignment_id)?
                {
                    input.task = profile;
                    input.assignment_shape_identity = Some(identity);
                    return Ok(());
                }
                parent_id
            }
            Some(parent_id) => {
                bail!(
                    "nested worker '{}' is not registered under parent assignment '{}'",
                    assignment_id,
                    parent_id
                );
            }
            None => assignment_id,
        };
        if let Some((profile, identity)) = self.projected_shape(shape_owner, role) {
            input.task = profile;
            input.assignment_shape_identity = Some(identity.clone());
            return Ok(());
        }
        if let Some((assignment_role, _)) = self.entries.get(shape_owner) {
            if *assignment_role == role {
                input.task = task_profile_with_assessment(role, None, None, None)?;
                return Ok(());
            }
        }
        // Other roles have no declaration for this target.
        // They must not inherit a different assignment's shape or learned rows.
        input.task = if matches!(
            role,
            AgentRole::Supervisor | AgentRole::GateClassifier | AgentRole::Auditor
        ) {
            task_profile_for_role(role)
        } else {
            task_profile_with_assessment(role, None, None, None)?
        };
        Ok(())
    }

    pub(in crate::supervise) fn validate_current_assignment(
        &self,
        plan: &SupervisorPlan,
        assignment: &OrchestratorAssignment,
        frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
    ) -> Result<()> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let (role, shape) = self
            .entries
            .get(&assignment.id)
            .context("dispatch has an unknown assignment shape")?;
        let index = plan
            .assignments
            .iter()
            .position(|entry| entry.id == assignment.id)
            .context("dispatch assignment is absent from the current plan")?;
        if *role != assignment.role || plan.assignments[index] != *assignment {
            bail!("dispatch assignment differs from the current plan");
        }
        match (&assignment.assignment_shape, shape) {
            (Some(declaration), Some(expected)) => {
                let current = declaration.validate(
                    plan,
                    index,
                    &self.schedule,
                    frozen.context("dispatch assignment shape has no frozen policy")?,
                )?;
                if &current != expected {
                    bail!("dispatch assignment shape differs from selection state");
                }
            }
            (None, None) => {}
            _ => bail!("dispatch assignment shape declaration changed"),
        }
        Ok(())
    }

    pub(in crate::supervise) fn validate_event(
        &self,
        assignment_id: &str,
        event: &SupervisorSelectionEvent,
    ) -> Result<()> {
        if event.parent_assignment_id.is_some() {
            bail!("top-level completed selection event must not carry a nested parent identity");
        }
        if self.has_registered_top_level_assignments()
            && !self.has_top_level_assignment(assignment_id)
        {
            bail!("completed selection has an unknown assignment identity");
        }
        if !self.entries.is_empty() && !self.entries.contains_key(assignment_id) {
            bail!("completed selection has an unknown assignment identity");
        }
        self.validate_event_shape(self.projected_shape(assignment_id, event.role), event)
    }

    pub(in crate::supervise) fn validate_nested_worker_event(
        &self,
        parent_id: &str,
        worker_id: &str,
        event: &SupervisorSelectionEvent,
    ) -> Result<()> {
        if event.role != AgentRole::Worker
            || event.parent_assignment_id.as_deref() != Some(parent_id)
            || event.assignment_id.as_deref() != Some(worker_id)
            || !self.is_nested_worker_of(parent_id, worker_id)
        {
            bail!(
                "completed selection nested worker '{}' is not registered under parent '{}'",
                worker_id,
                parent_id
            );
        }
        let expected = self.projected_nested_shape(parent_id, worker_id)?;
        if event.primary_cause == SupervisorSelectionEventCause::Initial && expected.is_none() {
            bail!("initial Worker selection requires its validated nested assignment shape");
        }
        // Older capacity retries were authenticated with the enclosing shape.
        // Their history retains that identity and cannot match an exact Worker.
        if event.primary_cause == SupervisorSelectionEventCause::Retry {
            let parent = self.projected_shape(parent_id, AgentRole::Worker);
            if parent.as_ref().is_some_and(|(_, identity)| {
                event
                    .provenance
                    .normalized_input
                    .assignment_shape_identity
                    .as_ref()
                    == Some(*identity)
            }) {
                return self.validate_event_shape(parent, event);
            }
        }
        self.validate_event_shape(
            expected
                .as_ref()
                .map(|(profile, identity)| (profile.clone(), identity)),
            event,
        )
    }

    fn validate_event_shape(
        &self,
        expected: Option<(TaskProfile, &AssignmentShapeIdentity)>,
        event: &SupervisorSelectionEvent,
    ) -> Result<()> {
        let input = &event.provenance.normalized_input;
        let Some(identity) = input.assignment_shape_identity.as_ref() else {
            if expected.is_some() {
                bail!("completed selection omitted its validated assignment shape");
            }
            return Ok(());
        };
        let (profile, expected_identity) =
            expected.context("completed selection has an undeclared assignment shape")?;
        if expected_identity != identity
            || profile != input.task
            || event.provenance.normalized_task != input.task
        {
            bail!("completed selection differs from its validated assignment shape");
        }
        Ok(())
    }
}
