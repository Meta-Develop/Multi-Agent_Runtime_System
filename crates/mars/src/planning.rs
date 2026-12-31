pub(crate) use crate::sharding::{
    enumerate as enumerate_exploration_shards, parse_goal as parse_sharded_goal,
};

use crate::{
    decision_ref::DecisionRef,
    llm::{LlmProvider, LlmRequest, LlmResponse, PromptContext, Redactor, RequestBudget, Usage},
    repo_semantic,
    safe_state::{
        BoundedTreeEntry, BoundedTreeEntryKind, BoundedTreeWalkAction, BoundedTreeWalkLimits,
        BoundedTreeWalkOptions, BoundedTreeWalker, DirectoryBindingGuard,
    },
    sync::normalize_repo_relative_path,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const DESIGN_DECISION_MARKER: &str = "design-decision:";
pub(crate) const AUTHORITATIVE_LITERAL_FILE_EDIT_DIAGNOSTIC: &str =
    "an explicit literal single-file append directive bounded the task before semantic inference";

const REPOSITORY_INVENTORY_MAX_DEPTH: usize = 128;
const REPOSITORY_INVENTORY_MAX_ENTRIES: usize = 100_000;
const REPOSITORY_INVENTORY_MAX_PATH_BYTES: usize = 4096;
const REPOSITORY_INVENTORY_MAX_TOTAL_PATH_BYTES: usize = 64 * 1024 * 1024;
const REPOSITORY_INVENTORY_MAX_REPORTED_NESTED_BOUNDARIES: usize = 3;
const TASK_SPEC_MAX_FRAGMENTS: usize = 128;
const TASK_SPEC_MAX_FRAGMENT_BYTES: usize = 16 * 1024;
const TASK_SPEC_MAX_TOTAL_BYTES: usize = 256 * 1024;
const TASK_PROPOSAL_MAX_ASSIGNMENTS: usize =
    crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS;
const TASK_PROPOSAL_MAX_SCOPE_ITEMS_PER_ASSIGNMENT: usize = 4096;
const TASK_PROPOSAL_MAX_TOTAL_SCOPE_ITEMS: usize = 16_384;
const TASK_PROPOSAL_MAX_REPORTED_CONFLICTS: usize = 4096;
const MAX_NAMED_PATH_EXPANSION: usize = 128;
const PROVIDER_PLANNING_MAX_FEEDBACK_ITEMS: usize = 128;
const PROVIDER_PLANNING_MAX_FEEDBACK_ITEM_BYTES: usize = 16 * 1024;
const PROVIDER_PLANNING_MAX_TOTAL_FEEDBACK_BYTES: usize = 256 * 1024;
const DEFAULT_PROVIDER_MAX_CHILD_ASSIGNMENTS: usize =
    crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS;
const DEFAULT_PROVIDER_MAX_DEPTH: usize = 4;
pub const MAX_PROVIDER_REPLANS: usize = 2;
#[cfg(not(test))]
const REPOSITORY_INVENTORY_MAX_DURATION: Duration = Duration::from_secs(30);
#[cfg(test)]
const REPOSITORY_INVENTORY_MAX_DURATION: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskPathProposalDiagnostics {
    #[serde(default)]
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl TaskPathProposalDiagnostics {
    pub fn is_empty(&self) -> bool {
        !self.degraded && self.notes.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskPathProposal {
    pub paths: Vec<PathBuf>,
    pub diagnostics: TaskPathProposalDiagnostics,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskSpecFragment {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskCoverageGapKind {
    UnmatchedScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskCoverageGap {
    pub fragment_id: String,
    pub kind: TaskCoverageGapKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskAssignmentProposal {
    pub id: String,
    pub task: String,
    pub fragment_ids: Vec<String>,
    pub assigned_paths: Vec<PathBuf>,
    pub semantic_symbols: Vec<String>,
    pub semantic_modules: Vec<String>,
    /// Spec design-decision question keys this assignment depends on.
    ///
    /// Empty means the assignment declared no design dependency. Provider
    /// proposals that omit a spec-declared key fail closed during validation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decision_dependencies: Vec<String>,
}

/// One `design-decision:` claim parsed from a task spec or fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclaredDesignDecision {
    pub question_key: String,
    pub question: String,
    pub resolution: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskScopeConflictKind {
    PathOverlap,
    SymbolOverlap,
    ModuleOverlap,
    ModuleHierarchyOverlap,
    ModuleSymbolOverlap,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct TaskScopeConflict {
    pub kind: TaskScopeConflictKind,
    pub left_assignment_id: String,
    pub right_assignment_id: String,
    pub left_value: String,
    pub right_value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskDisjointnessReport {
    pub disjoint: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<TaskScopeConflict>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conflicts_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskDecompositionProposal {
    pub fragments: Vec<TaskSpecFragment>,
    pub assignments: Vec<TaskAssignmentProposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<TaskCoverageGap>,
    pub diagnostics: TaskPathProposalDiagnostics,
    pub disjointness: TaskDisjointnessReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderTaskPlan {
    pub assignments: Vec<TaskAssignmentProposal>,
}

/// One provider-proposed assignment in a recursive planning tree.
///
/// Root assignments have depth 1, their direct children have depth 2, and so
/// on. A node with no `child_assignments` is an executable leaf. Internal-node
/// fragment ids are an aggregate declaration and must exactly match the union
/// of their executable descendant leaves.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderTaskAssignmentTree {
    pub id: String,
    pub task: String,
    pub fragment_ids: Vec<String>,
    #[serde(default)]
    pub assigned_paths: Vec<PathBuf>,
    #[serde(default)]
    pub semantic_symbols: Vec<String>,
    #[serde(default)]
    pub semantic_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decision_dependencies: Vec<String>,
    /// Files this assignment creates. Each must be absent from the inventory
    /// and from disk, below an existing directory, and outside protected roots.
    /// The flattened proposal lists them in `assigned_paths`, so the ordinary
    /// disjointness and scope bounds cover existing and new files alike.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_assignments: Vec<ProviderTaskAssignmentTree>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderRecursiveTaskPlan {
    pub assignments: Vec<ProviderTaskAssignmentTree>,
}

const OWNER_QUESTION_MAX_TEXT_BYTES: usize = 512;
const OWNER_QUESTION_MAX_OPTIONS: usize = 5;
const OWNER_QUESTION_MAX_OPTION_BYTES: usize = 256;

/// One question that only the owner can answer. A self-exploring provider
/// returns it instead of assignments when it would otherwise have to guess.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerQuestion {
    pub question: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
}

impl OwnerQuestion {
    /// Bound the text and refuse control and invisible characters, since it is
    /// shown to the owner as it is.
    fn validated(self) -> Result<Self> {
        let options = self
            .options
            .iter()
            .map(|option| owner_text("option", option, OWNER_QUESTION_MAX_OPTION_BYTES))
            .collect::<Result<Vec<_>>>()?;
        if options.len() > OWNER_QUESTION_MAX_OPTIONS {
            bail!("needs_owner has more than {OWNER_QUESTION_MAX_OPTIONS} options");
        }
        if options.iter().collect::<BTreeSet<_>>().len() != options.len() {
            bail!("needs_owner repeats an option");
        }
        Ok(Self {
            question: owner_text("question", &self.question, OWNER_QUESTION_MAX_TEXT_BYTES)?,
            reason: self
                .reason
                .as_deref()
                .map(|reason| owner_text("reason", reason, OWNER_QUESTION_MAX_TEXT_BYTES))
                .transpose()?,
            options,
        })
    }
}

fn owner_text(field: &str, text: &str, max_bytes: usize) -> Result<String> {
    if text.len() > max_bytes {
        bail!("needs_owner {field} exceeds {max_bytes} bytes");
    }
    if text.chars().any(char::is_control) {
        bail!("needs_owner {field} contains a control character");
    }
    if text.chars().any(is_invisible_format) {
        bail!("needs_owner {field} contains an invisible or text direction character");
    }
    let text = text.trim();
    if text.is_empty() {
        bail!("needs_owner {field} is empty");
    }
    Ok(text.to_string())
}

/// Line and paragraph separators, zero-width characters and direction controls.
/// They can split a line, hide a difference or reorder what the owner reads.
fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{2028}'
            | '\u{2029}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061c}'
            | '\u{feff}'
    )
}

/// The typed error of a provider that asked the owner instead of planning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the planner needs an owner decision: {}", .0.question)]
pub struct ProviderNeedsOwner(pub OwnerQuestion);

/// Wire representation of a provider-proposed recursive assignment node.
/// Extends [`ProviderTaskAssignmentTree`] with optional dependency edges
/// (`depends_on`) and bounded multi-step subtree refinement flags
/// (`needs_refinement`) without changing the public struct layout.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawProviderTaskAssignmentTree {
    id: String,
    task: String,
    fragment_ids: Vec<String>,
    #[serde(default)]
    assigned_paths: Vec<PathBuf>,
    #[serde(default)]
    semantic_symbols: Vec<String>,
    #[serde(default)]
    semantic_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    decision_dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    depends_on: Vec<String>,
    #[serde(default)]
    needs_refinement: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    new_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    child_assignments: Vec<RawProviderTaskAssignmentTree>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawProviderRecursiveTaskPlan {
    assignments: Vec<RawProviderTaskAssignmentTree>,
}

impl From<TaskAssignmentProposal> for RawProviderTaskAssignmentTree {
    fn from(assignment: TaskAssignmentProposal) -> Self {
        Self {
            id: assignment.id,
            task: assignment.task,
            fragment_ids: assignment.fragment_ids,
            assigned_paths: assignment.assigned_paths,
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            decision_dependencies: assignment.decision_dependencies,
            depends_on: Vec::new(),
            needs_refinement: false,
            new_files: Vec::new(),
            child_assignments: Vec::new(),
        }
    }
}

impl From<ProviderTaskPlan> for RawProviderRecursiveTaskPlan {
    fn from(plan: ProviderTaskPlan) -> Self {
        Self {
            assignments: plan
                .assignments
                .into_iter()
                .map(RawProviderTaskAssignmentTree::from)
                .collect(),
        }
    }
}

/// A self-exploring provider's reply: assignments or a question, never both.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfExploreReply {
    #[serde(default)]
    assignments: Vec<RawProviderTaskAssignmentTree>,
    #[serde(default)]
    needs_owner: Option<OwnerQuestion>,
}

impl ProviderTaskAssignmentTree {
    /// Existing and new files, in path order.
    pub fn owned_paths(&self) -> Vec<PathBuf> {
        self.assigned_paths
            .iter()
            .chain(&self.new_files)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

impl From<TaskAssignmentProposal> for ProviderTaskAssignmentTree {
    fn from(assignment: TaskAssignmentProposal) -> Self {
        Self {
            id: assignment.id,
            task: assignment.task,
            fragment_ids: assignment.fragment_ids,
            assigned_paths: assignment.assigned_paths,
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            decision_dependencies: assignment.decision_dependencies,
            new_files: Vec::new(),
            child_assignments: Vec::new(),
        }
    }
}

impl From<ProviderTaskPlan> for ProviderRecursiveTaskPlan {
    fn from(plan: ProviderTaskPlan) -> Self {
        Self {
            assignments: plan
                .assignments
                .into_iter()
                .map(ProviderTaskAssignmentTree::from)
                .collect(),
        }
    }
}

/// Parses `design-decision:` claims from spec or assignment text.
///
/// Duplicate keys with the same question and resolution are collapsed.
/// Inconsistent duplicates fail closed so dependents cannot dispatch.
pub fn parse_declared_design_decisions(text: &str) -> Result<Vec<DeclaredDesignDecision>> {
    let mut by_key = BTreeMap::new();
    let mut remaining = text;
    while let Some(offset) = remaining.find(DESIGN_DECISION_MARKER) {
        let after = remaining[offset + DESIGN_DECISION_MARKER.len()..].trim_start();
        let parsed = parse_one_declared_design_decision(after)?;
        if let Some(existing) = by_key.get(&parsed.question_key) {
            if existing != &parsed {
                anyhow::bail!(
                    "generated design decision '{}' has inconsistent question or resolution; dependent dispatch is blocked until reconciled",
                    parsed.question_key
                );
            }
        } else {
            by_key.insert(parsed.question_key.clone(), parsed);
        }
        remaining = after;
    }
    Ok(by_key.into_values().collect())
}

fn parse_one_declared_design_decision(after_marker: &str) -> Result<DeclaredDesignDecision> {
    let Some((question_key, rest)) = after_marker.split_once(':') else {
        anyhow::bail!("generated design-decision is missing a question-key terminator ':'");
    };
    let Some((question, resolution)) = rest.split_once(" = ") else {
        anyhow::bail!(
            "generated design-decision '{}' is missing ' = ' between question and resolution",
            question_key.trim()
        );
    };
    let resolution = resolution
        .lines()
        .next()
        .unwrap_or(resolution)
        .trim()
        .trim_end_matches('.')
        .trim();
    let reference = DecisionRef::new(question_key)?;
    Ok(DeclaredDesignDecision {
        question_key: reference.question_key().to_string(),
        question: question.trim().to_string(),
        resolution: resolution.to_string(),
    })
}

fn decision_dependency_keys_from_text(text: &str) -> Result<Vec<String>> {
    Ok(parse_declared_design_decisions(text)?
        .into_iter()
        .map(|decision| decision.question_key)
        .collect())
}

fn with_inferred_decision_dependencies(
    mut assignment: TaskAssignmentProposal,
) -> Result<TaskAssignmentProposal> {
    assignment.decision_dependencies = decision_dependency_keys_from_text(&assignment.task)?;
    Ok(assignment)
}

fn declared_design_decisions_from_fragments(
    fragments: &[TaskSpecFragment],
    allowed_fragment_ids: Option<&BTreeSet<String>>,
) -> Result<Vec<DeclaredDesignDecision>> {
    let mut text = String::new();
    for fragment in fragments {
        if allowed_fragment_ids.is_some_and(|allowed| !allowed.contains(&fragment.id)) {
            continue;
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&fragment.text);
    }
    parse_declared_design_decisions(&text)
}

/// How a provider learns which repository files exist.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderInventoryMode {
    /// Send every repository path and semantic name in the request.
    #[default]
    Embedded,
    /// Send a bounded top-level summary only. The provider reads the repository
    /// itself, and every returned path is still validated against the inventory.
    SelfExplore,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProviderPlanningConfig {
    pub request_id_prefix: String,
    pub model: String,
    #[serde(default = "default_provider_max_child_assignments")]
    pub max_child_assignments: usize,
    #[serde(default = "default_provider_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub inventory_mode: ProviderInventoryMode,
}

impl ProviderPlanningConfig {
    pub fn new(request_id_prefix: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            request_id_prefix: request_id_prefix.into(),
            model: model.into(),
            max_child_assignments: DEFAULT_PROVIDER_MAX_CHILD_ASSIGNMENTS,
            max_depth: DEFAULT_PROVIDER_MAX_DEPTH,
            inventory_mode: ProviderInventoryMode::Embedded,
        }
    }

    pub fn with_inventory_mode(mut self, inventory_mode: ProviderInventoryMode) -> Self {
        self.inventory_mode = inventory_mode;
        self
    }

    pub fn with_max_child_assignments(mut self, max_child_assignments: usize) -> Self {
        self.max_child_assignments = max_child_assignments;
        self
    }

    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }
}

const fn default_provider_max_child_assignments() -> usize {
    DEFAULT_PROVIDER_MAX_CHILD_ASSIGNMENTS
}

const fn default_provider_max_depth() -> usize {
    DEFAULT_PROVIDER_MAX_DEPTH
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct TaskExecutionFeedback {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_assignment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_assignment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_gap_fragment_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPlanningSource {
    Heuristic,
    Provider,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPlanningSession {
    proposal: TaskDecompositionProposal,
    source: TaskPlanningSource,
    provider_id: Option<String>,
    model: Option<String>,
    provider_usage: Usage,
    replans_used: usize,
    completed_fragment_ids: BTreeSet<String>,
    completed_assignments: Vec<TaskAssignmentProposal>,
    provider_assignment_tree: Vec<ProviderTaskAssignmentTree>,
    assignment_dependencies: BTreeMap<String, Vec<String>>,
    dependency_waves: Vec<Vec<String>>,
    refinement_requested_ids: BTreeSet<String>,
}

impl TaskPlanningSession {
    pub fn proposal(&self) -> &TaskDecompositionProposal {
        &self.proposal
    }

    pub fn into_proposal(self) -> TaskDecompositionProposal {
        self.proposal
    }

    pub fn source(&self) -> TaskPlanningSource {
        self.source
    }

    pub fn provider_id(&self) -> Option<&str> {
        self.provider_id.as_deref()
    }

    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    pub fn provider_usage(&self) -> Usage {
        self.provider_usage
    }

    pub fn replans_used(&self) -> usize {
        self.replans_used
    }

    /// Returns the last provider assignment forest that passed deterministic
    /// validation. Heuristic-only sessions return an empty slice.
    pub fn provider_assignment_tree(&self) -> &[ProviderTaskAssignmentTree] {
        &self.provider_assignment_tree
    }

    /// Validated per-assignment explicit prerequisite IDs (`depends_on`).
    pub fn assignment_dependencies(&self) -> &BTreeMap<String, Vec<String>> {
        &self.assignment_dependencies
    }

    /// Validated DAG-ordered wave buckets computed from `assignment_dependencies`.
    /// Empty when no assignment declared explicit dependencies.
    pub fn dependency_waves(&self) -> &[Vec<String>] {
        &self.dependency_waves
    }

    /// Assignment IDs that explicitly requested a bounded follow-up refinement pass.
    pub fn refinement_requested_ids(&self) -> &BTreeSet<String> {
        &self.refinement_requested_ids
    }

    pub fn completed_fragment_ids(&self) -> &BTreeSet<String> {
        &self.completed_fragment_ids
    }

    pub fn completed_assignments(&self) -> &[TaskAssignmentProposal] {
        &self.completed_assignments
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct FanOutWidthWarning {
    pub code: String,
    pub configured_max_child_assignments: usize,
    pub independent_scope_count: usize,
    pub message: String,
}

impl fmt::Display for FanOutWidthWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

pub fn fan_out_width_warning(
    max_child_assignments: usize,
    independent_scope_count: usize,
) -> Option<FanOutWidthWarning> {
    (max_child_assignments == 1 && independent_scope_count > 1).then(|| {
        FanOutWidthWarning {
            code: "planning_width_pinned_to_one".to_string(),
            configured_max_child_assignments: max_child_assignments,
            independent_scope_count,
            message: format!(
                "max_child_assignments is pinned to 1 despite {independent_scope_count} independent scopes; this plan serializes work that can fan out"
            ),
        }
    })
}

struct NormalizedTaskScope {
    id: String,
    paths: Vec<PathBuf>,
    symbols: Vec<String>,
    modules: Vec<String>,
}

pub fn task_assignment_disjointness(
    assignments: &[TaskAssignmentProposal],
) -> Result<TaskDisjointnessReport> {
    if assignments.len() > TASK_PROPOSAL_MAX_ASSIGNMENTS {
        anyhow::bail!(
            "task proposal contains {} assignments but at most {} are allowed",
            assignments.len(),
            TASK_PROPOSAL_MAX_ASSIGNMENTS
        );
    }
    let mut ids = BTreeSet::new();
    let mut normalized = Vec::with_capacity(assignments.len());
    let mut total_scope_items = 0usize;
    for assignment in assignments {
        let id = assignment.id.trim();
        if id.is_empty() {
            anyhow::bail!("task assignment proposal id cannot be empty");
        }
        if !ids.insert(id.to_string()) {
            anyhow::bail!("duplicate task assignment proposal id '{id}'");
        }
        let scope_items = assignment
            .assigned_paths
            .len()
            .checked_add(assignment.semantic_symbols.len())
            .and_then(|count| count.checked_add(assignment.semantic_modules.len()))
            .context("task assignment proposal scope item count overflowed")?;
        if scope_items > TASK_PROPOSAL_MAX_SCOPE_ITEMS_PER_ASSIGNMENT {
            anyhow::bail!(
                "task assignment proposal '{id}' contains {scope_items} scope items but at most {} are allowed",
                TASK_PROPOSAL_MAX_SCOPE_ITEMS_PER_ASSIGNMENT
            );
        }
        total_scope_items = total_scope_items
            .checked_add(scope_items)
            .context("task proposal total scope item count overflowed")?;
        if total_scope_items > TASK_PROPOSAL_MAX_TOTAL_SCOPE_ITEMS {
            anyhow::bail!(
                "task proposal contains {total_scope_items} scope items but at most {} are allowed",
                TASK_PROPOSAL_MAX_TOTAL_SCOPE_ITEMS
            );
        }
        normalized.push(normalize_task_scope(assignment)?);
    }

    let mut conflicts = Vec::new();
    let mut conflicts_truncated = false;
    'assignments: for left_index in 0..normalized.len() {
        for right in &normalized[left_index + 1..] {
            if collect_task_scope_conflicts(&normalized[left_index], right, &mut conflicts) {
                conflicts_truncated = true;
                break 'assignments;
            }
        }
    }
    conflicts.sort();
    conflicts.dedup();
    Ok(TaskDisjointnessReport {
        disjoint: conflicts.is_empty(),
        conflicts,
        conflicts_truncated,
    })
}

pub fn validate_task_assignment_disjointness(assignments: &[TaskAssignmentProposal]) -> Result<()> {
    let report = task_assignment_disjointness(assignments)?;
    if let Some(conflict) = report.conflicts.first() {
        anyhow::bail!(
            "task assignments '{}' and '{}' are not disjoint: {:?} between '{}' and '{}'",
            conflict.left_assignment_id,
            conflict.right_assignment_id,
            conflict.kind,
            conflict.left_value,
            conflict.right_value
        );
    }
    Ok(())
}

fn normalize_task_scope(assignment: &TaskAssignmentProposal) -> Result<NormalizedTaskScope> {
    let paths = assignment
        .assigned_paths
        .iter()
        .map(normalize_repo_relative_path)
        .collect::<std::result::Result<BTreeSet<_>, _>>()
        .with_context(|| {
            format!(
                "task assignment proposal '{}' has an invalid path",
                assignment.id
            )
        })?
        .into_iter()
        .collect();
    let symbols = normalize_semantic_values(&assignment.semantic_symbols)?;
    let modules = normalize_semantic_values(&assignment.semantic_modules)?;
    Ok(NormalizedTaskScope {
        id: assignment.id.trim().to_string(),
        paths,
        symbols,
        modules,
    })
}

fn normalize_semantic_values(values: &[String]) -> Result<Vec<String>> {
    values
        .iter()
        .map(|value| normalize_semantic_value(value))
        .collect::<Result<BTreeSet<_>>>()
        .map(BTreeSet::into_iter)
        .map(Iterator::collect)
}

fn normalize_semantic_value(value: &str) -> Result<String> {
    let mut parts = value
        .trim()
        .split("::")
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if parts.is_empty() {
        anyhow::bail!("semantic intent cannot be empty");
    }
    if parts.first().is_some_and(|part| part != "crate") {
        parts.insert(0, "crate".to_string());
    }
    Ok(parts.join("::"))
}

fn collect_task_scope_conflicts(
    left: &NormalizedTaskScope,
    right: &NormalizedTaskScope,
    conflicts: &mut Vec<TaskScopeConflict>,
) -> bool {
    for left_path in &left.paths {
        for right_path in &right.paths {
            if paths_overlap(left_path, right_path) {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::PathOverlap,
                    left,
                    right,
                    left_path.display().to_string(),
                    right_path.display().to_string(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            }
        }
    }
    for left_symbol in &left.symbols {
        for right_symbol in &right.symbols {
            if left_symbol == right_symbol {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::SymbolOverlap,
                    left,
                    right,
                    left_symbol.clone(),
                    right_symbol.clone(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            }
        }
    }
    for left_module in &left.modules {
        for right_module in &right.modules {
            if left_module == right_module {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::ModuleOverlap,
                    left,
                    right,
                    left_module.clone(),
                    right_module.clone(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            } else if semantic_path_overlaps(left_module, right_module) {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::ModuleHierarchyOverlap,
                    left,
                    right,
                    left_module.clone(),
                    right_module.clone(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            }
        }
        for right_symbol in &right.symbols {
            if semantic_module_contains(left_module, right_symbol) {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::ModuleSymbolOverlap,
                    left,
                    right,
                    left_module.clone(),
                    right_symbol.clone(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            }
        }
    }
    for left_symbol in &left.symbols {
        for right_module in &right.modules {
            if semantic_module_contains(right_module, left_symbol) {
                conflicts.push(scope_conflict(
                    TaskScopeConflictKind::ModuleSymbolOverlap,
                    left,
                    right,
                    left_symbol.clone(),
                    right_module.clone(),
                ));
                if conflicts.len() >= TASK_PROPOSAL_MAX_REPORTED_CONFLICTS {
                    return true;
                }
            }
        }
    }
    false
}

fn scope_conflict(
    kind: TaskScopeConflictKind,
    left: &NormalizedTaskScope,
    right: &NormalizedTaskScope,
    left_value: String,
    right_value: String,
) -> TaskScopeConflict {
    TaskScopeConflict {
        kind,
        left_assignment_id: left.id.clone(),
        right_assignment_id: right.id.clone(),
        left_value,
        right_value,
    }
}

fn semantic_path_overlaps(left: &str, right: &str) -> bool {
    let left = left.split("::").collect::<Vec<_>>();
    let right = right.split("::").collect::<Vec<_>>();
    left.starts_with(&right) || right.starts_with(&left)
}

fn semantic_module_contains(module: &str, symbol: &str) -> bool {
    let module = module.split("::").collect::<Vec<_>>();
    let symbol = symbol.split("::").collect::<Vec<_>>();
    symbol.starts_with(&module)
}

pub fn propose_task_decomposition(
    repo: &Path,
    title: &str,
    body: &str,
) -> Result<TaskDecompositionProposal> {
    let fragments = task_spec_fragments(title, body)?;
    propose_task_decomposition_from_fragments(repo, fragments, title, body)
}

#[cfg(test)]
pub(crate) fn task_planning_session_with_test_inventory(
    repo: &Path,
    title: &str,
    body: &str,
    files: Vec<PathBuf>,
) -> Result<TaskPlanningSession> {
    Ok(TaskPlanningSession {
        proposal: propose_task_decomposition_from_inventory(
            repo,
            task_spec_fragments(title, body)?,
            title,
            body,
            PlanningFileInventory {
                files,
                nested_repository_boundaries: Vec::new(),
            },
            TaskPathProposalDiagnostics::default(),
        )?,
        source: TaskPlanningSource::Heuristic,
        provider_id: None,
        model: None,
        provider_usage: Usage::default(),
        replans_used: 0,
        completed_fragment_ids: BTreeSet::new(),
        completed_assignments: Vec::new(),
        provider_assignment_tree: Vec::new(),
        assignment_dependencies: BTreeMap::new(),
        dependency_waves: Vec::new(),
        refinement_requested_ids: BTreeSet::new(),
    })
}

fn propose_task_decomposition_from_fragments(
    repo: &Path,
    fragments: Vec<TaskSpecFragment>,
    title: &str,
    body: &str,
) -> Result<TaskDecompositionProposal> {
    let mut diagnostics = TaskPathProposalDiagnostics::default();
    let inventory = collect_planning_files(repo, title, body, &mut diagnostics)?;
    propose_task_decomposition_from_inventory(repo, fragments, title, body, inventory, diagnostics)
}

fn propose_task_decomposition_from_inventory(
    repo: &Path,
    fragments: Vec<TaskSpecFragment>,
    title: &str,
    body: &str,
    inventory: PlanningFileInventory,
    mut diagnostics: TaskPathProposalDiagnostics,
) -> Result<TaskDecompositionProposal> {
    let files = inventory.files;
    let file_set = files.iter().cloned().collect::<BTreeSet<_>>();
    if let Some(assignment) =
        authoritative_single_file_assignment(title, body, &fragments, &file_set)?
    {
        diagnostics.notes.push(
            "an explicit single-file-only directive bounded the task before semantic inference"
                .to_string(),
        );
        if explicit_existing_file_line_edit_target(&format!("{title}\n{body}")).as_ref()
            == assignment.assigned_paths.first()
        {
            diagnostics
                .notes
                .push(AUTHORITATIVE_LITERAL_FILE_EDIT_DIAGNOSTIC.to_string());
        }
        return Ok(TaskDecompositionProposal {
            fragments,
            assignments: vec![with_inferred_decision_dependencies(assignment)?],
            coverage_gaps: Vec::new(),
            diagnostics,
            disjointness: TaskDisjointnessReport {
                disjoint: true,
                conflicts: Vec::new(),
                conflicts_truncated: false,
            },
        });
    }
    if let Some(assignment) = authoritative_new_file_creation_assignment(
        repo,
        title,
        body,
        &fragments,
        &file_set,
        &inventory.nested_repository_boundaries,
    ) {
        diagnostics.notes.push(
            "an explicit safe new-file creation directive bounded the task before semantic inference"
                .to_string(),
        );
        return Ok(TaskDecompositionProposal {
            fragments,
            assignments: vec![with_inferred_decision_dependencies(assignment)?],
            coverage_gaps: Vec::new(),
            diagnostics,
            disjointness: TaskDisjointnessReport {
                disjoint: true,
                conflicts: Vec::new(),
                conflicts_truncated: false,
            },
        });
    }
    let targets = fragments
        .iter()
        .map(|fragment| fragment_target_text(&fragment.text))
        .collect::<Vec<_>>();
    let mut named_scopes = targets
        .iter()
        .map(|target| match_named_paths_in_text(target, &file_set))
        .collect::<Vec<_>>();
    if !spec_blocks_creatable_paths(title, body, &fragments, &named_scopes, &file_set) {
        for (fragment, named) in fragments.iter().zip(&mut named_scopes) {
            promote_explicit_creatable_fragment_paths(
                repo,
                &fragment.text,
                named,
                &file_set,
                &inventory.nested_repository_boundaries,
            );
        }
    }
    let all_named_paths = named_scopes
        .iter()
        .flat_map(|named| named.resolved.iter().cloned())
        .collect::<BTreeSet<_>>();
    let existing_named_paths = all_named_paths
        .iter()
        .filter(|path| file_set.contains(*path))
        .cloned()
        .collect::<BTreeSet<_>>();
    let scan_files = if targets.iter().zip(&named_scopes).any(|(target, named)| {
        !target.is_empty() && named.resolved.is_empty() && named.unresolved.is_empty()
    }) {
        &file_set
    } else {
        &existing_named_paths
    };
    let semantic_scan = repo_semantic::scan_repository_with_exclusions(
        repo,
        Some(scan_files),
        &inventory.nested_repository_boundaries,
    );
    let semantic_map = semantic_scan.as_ref().ok();
    let list_items = body
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            let (item, marked) = strip_markdown_fragment_marker(line);
            (marked && !line.starts_with('#')).then(|| normalize_fragment_text(item))
        })
        .collect::<Vec<_>>();
    let mut candidates = Vec::new();
    let mut coverage_gaps = Vec::new();
    let mut missing_named_paths = Vec::new();
    let mut active_scope = None;
    for (index, ((fragment, target), named)) in fragments
        .iter()
        .zip(&targets)
        .zip(&named_scopes)
        .enumerate()
    {
        diagnostics.notes.extend(named.notes.iter().cloned());
        if !named.unresolved.is_empty() {
            if named.notes.is_empty() {
                missing_named_paths.extend(named.unresolved.iter().cloned());
            }
            coverage_gaps.push(TaskCoverageGap {
                fragment_id: fragment.id.clone(),
                kind: TaskCoverageGapKind::UnmatchedScope,
                message: format!(
                    "could not resolve named repository path(s) to readable regular files: {}",
                    named.unresolved.join(", ")
                ),
            });
            active_scope = None;
            continue;
        }

        let proposed = if named.resolved.is_empty() {
            let is_summary_title =
                index == 0 && !title.trim().is_empty() && !all_named_paths.is_empty();
            // A refinement or summary can mention incidental prose matches.
            // Require a direct target before widening an existing edit scope.
            let structured = is_summary_title || active_scope.is_some();
            let (direct_target, has_edit_object) = continuation_target_text(target);
            let direct_file_scope = has_edit_object
                .then(|| unique_rust_file_scope(&direct_target, &file_set))
                .flatten();
            let inferred = propose_fragment_scope(
                fragment,
                if structured { &direct_target } else { target },
                &files,
                &file_set,
                semantic_map,
                direct_file_scope.as_ref(),
            )?;
            let inherited = active_scope.or_else(|| {
                // A summary title with no target can accompany the first edit.
                if is_summary_title {
                    named_scopes
                        .iter()
                        .find(|named| !named.resolved.is_empty())
                        .map(|named| (&named.resolved, true))
                } else {
                    None
                }
            });
            match inherited {
                Some((scope, allows_refinements))
                    if if inferred.assignment.assigned_paths.is_empty() {
                        (allows_refinements && !has_edit_object) || target.is_empty()
                    } else {
                        inferred
                            .assignment
                            .assigned_paths
                            .iter()
                            .all(|path| scope.contains(path))
                    } =>
                {
                    propose_fragment_scope(
                        fragment,
                        target,
                        &files,
                        &file_set,
                        semantic_map,
                        Some(scope),
                    )?
                }
                _ => {
                    active_scope = None;
                    inferred
                }
            }
        } else {
            let is_list_item = list_items.iter().any(|item| {
                fragment
                    .text
                    .strip_prefix(item)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
            });
            let allows_refinements = !is_list_item
                || fragment.text.ends_with(':')
                || explicit_scope_declarations(&fragment.text).next().is_some();
            active_scope = Some((&named.resolved, allows_refinements));
            propose_fragment_scope(
                fragment,
                target,
                &files,
                &file_set,
                semantic_map,
                Some(&named.resolved),
            )?
        };
        if proposed.suppressed_broad_paths > 0 {
            diagnostics.notes.push(format!(
                "{} preferred exact symbol implementation scope and suppressed {} broader module/declaration path match(es)",
                fragment.id, proposed.suppressed_broad_paths
            ));
        }
        let candidate = proposed.assignment;
        if candidate.assigned_paths.is_empty() {
            coverage_gaps.push(TaskCoverageGap {
                fragment_id: fragment.id.clone(),
                kind: TaskCoverageGapKind::UnmatchedScope,
                message: "no repository path (documentation, policy, script, or other file) or Rust semantic intent matched this fragment"
                    .to_string(),
            });
        } else {
            candidates.push(candidate);
        }
    }

    let mut unsupported_scan_files = BTreeSet::new();
    match semantic_scan {
        Ok(map) => {
            let mut error_count = 0;
            for error in &map.errors {
                if !scan_files.contains(&error.file) {
                    continue;
                }
                if error.kind == repo_semantic::SemanticScanErrorKind::Unsupported {
                    unsupported_scan_files.insert(error.file.clone());
                } else if all_named_paths.is_empty()
                    || all_named_paths.contains(&error.file)
                    || candidates
                        .iter()
                        .any(|candidate| candidate.assigned_paths.contains(&error.file))
                {
                    error_count += 1;
                }
            }
            if error_count > 0 {
                diagnostics.degraded = true;
                diagnostics.notes.push(format!(
                    "semantic scan reported {error_count} source error(s); affected fragments may have incomplete semantic intents"
                ));
            }
        }
        Err(_) => {
            diagnostics.degraded = true;
            diagnostics
                .notes
                .push("semantic scan failed; used filename-only Rust matching".to_string());
        }
    }

    let unsupported_covered_count = unsupported_scan_files
        .iter()
        .filter(|unsupported| {
            candidates.iter().any(|candidate| {
                candidate
                    .assigned_paths
                    .iter()
                    .any(|path| path == *unsupported || unsupported.starts_with(path))
            })
        })
        .count();
    if unsupported_covered_count > 0 {
        diagnostics.degraded = true;
        diagnostics.notes.push(format!(
            "semantic scan has no language adapter for {} proposed path(s); affected fragments use path-only scope",
            unsupported_covered_count
        ));
    }
    if !coverage_gaps.is_empty() {
        diagnostics.notes.push(format!(
            "{} of {} spec fragment(s) have no proposed repository scope",
            coverage_gaps.len(),
            fragments.len()
        ));
    }

    let mut assignments = coalesce_overlapping_assignments(candidates)?;
    for assignment in &mut assignments {
        assignment.task = assignment
            .fragment_ids
            .iter()
            .filter_map(|fragment_id| {
                fragments
                    .iter()
                    .find(|fragment| &fragment.id == fragment_id)
                    .map(|fragment| fragment.text.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    let disjointness = task_assignment_disjointness(&assignments)?;
    if !disjointness.disjoint {
        anyhow::bail!("internal task decomposition produced overlapping assignment scopes");
    }
    if assignments.is_empty() {
        let full_text = format!("{title}\n{body}");
        let directory_scopes = explicit_scope_declarations(&full_text)
            .filter_map(|raw| normalize_repo_relative_path(raw.trim_matches(['`', '\'', '"'])).ok())
            .filter(|scope| {
                fs::symlink_metadata(repo.join(scope)).is_ok_and(|metadata| metadata.is_dir())
            })
            .collect::<BTreeSet<_>>();
        if let Some(path) = missing_named_paths.iter().find(|path| {
            normalize_repo_relative_path(path)
                .ok()
                .is_none_or(|path| !directory_scopes.contains(&path))
        }) {
            anyhow::bail!(
                "named repository path '{path}' is not a readable regular file in the repository; provide an existing Git-visible or on-disk repo-relative file (documentation, policy, script, or other), or a Rust module/symbol"
            );
        }
    }
    Ok(TaskDecompositionProposal {
        fragments,
        assignments,
        coverage_gaps,
        diagnostics,
        disjointness,
    })
}

fn authoritative_single_file_assignment(
    title: &str,
    body: &str,
    fragments: &[TaskSpecFragment],
    file_set: &BTreeSet<PathBuf>,
) -> Result<Option<TaskAssignmentProposal>> {
    let full_text = format!("{title}\n{body}");
    let only_path = if let Some(path) = explicit_single_file_scope(&full_text, file_set)? {
        path
    } else {
        let named = match_named_paths_in_text(&fragment_target_text(&full_text), file_set);
        let Some(path) = named.resolved.first() else {
            return Ok(None);
        };
        if named.resolved.len() != 1
            || !named.unresolved.is_empty()
            || !(explicit_existing_file_line_edit_target(&full_text).as_ref() == Some(path)
                || full_text.lines().any(|line| {
                    is_single_file_only_directive(line)
                        && match_named_paths_in_text(&fragment_target_text(line), file_set)
                            .resolved
                            .contains(path)
                }))
        {
            return Ok(None);
        }
        path.clone()
    };
    let literal_edit =
        explicit_existing_file_line_edit_target(&full_text).as_ref() == Some(&only_path);

    Ok(Some(TaskAssignmentProposal {
        id: "assignment-001".to_string(),
        task: if literal_edit {
            // Fragment normalization must not rewrite whitespace in an exact literal.
            full_text.trim().to_string()
        } else {
            fragments
                .iter()
                .map(|fragment| fragment.text.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        },
        fragment_ids: fragments
            .iter()
            .map(|fragment| fragment.id.clone())
            .collect(),
        assigned_paths: vec![only_path],
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        decision_dependencies: Vec::new(),
    }))
}

fn explicit_single_file_scope(text: &str, file_set: &BTreeSet<PathBuf>) -> Result<Option<PathBuf>> {
    let mut scope = None;
    for raw in explicit_scope_declarations(text) {
        let parsed = literal_line_edit_path(raw);
        // A prose scope such as "Rust only" is not a file declaration.
        if !raw.starts_with(['`', '\'', '"'])
            && !raw.contains(['.', '/', '\\'])
            && !parsed
                .as_ref()
                .is_some_and(|(path, _)| file_set.contains(path))
        {
            continue;
        }
        if raw.contains(['\\', ':'])
            || raw
                .split(|ch: char| ch.is_whitespace() || matches!(ch, '`' | '\'' | '"' | ','))
                .any(|token| {
                    token.starts_with('/')
                        || token.split('/').any(|component| {
                            component == ".." || component.eq_ignore_ascii_case(".git")
                        })
                })
        {
            bail!("single-file scope must name one exact repository-relative file");
        }
        let Some((path, "")) = parsed else {
            continue;
        };
        // Missing files, directories and multi-path scopes use ordinary planning.
        if !file_set.contains(&path) {
            continue;
        }
        if scope.as_ref().is_some_and(|previous| previous != &path) {
            bail!("conflicting single-file scopes");
        }
        scope = Some(path);
    }
    Ok(scope)
}

fn explicit_scope_declarations(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .flat_map(scope_sentences)
        .filter_map(|sentence| {
            let (label, declaration) = sentence.trim().split_once(':')?;
            if !label.eq_ignore_ascii_case("scope") {
                return None;
            }
            let clause = declaration.trim().trim_end_matches('.');
            // Prefer the terminal qualifier over dots in filenames such as
            // `only.rs`. A capitalized sentence may follow without a space.
            let clause = if clause
                .split_whitespace()
                .next_back()
                .is_some_and(|word| word.eq_ignore_ascii_case("only"))
            {
                clause
            } else {
                let (index, _) = clause.match_indices('.').rfind(|(index, _)| {
                    clause[..*index]
                        .split_whitespace()
                        .next_back()
                        .is_some_and(|word| word.eq_ignore_ascii_case("only"))
                        && clause[index + 1..]
                            .chars()
                            .next()
                            .is_some_and(char::is_uppercase)
                })?;
                &clause[..index]
            };
            let (path, qualifier) = clause.rsplit_once(char::is_whitespace)?;
            if !qualifier.eq_ignore_ascii_case("only") {
                return None;
            }
            Some(path.trim())
        })
}

fn scope_sentences(mut remaining: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let end = remaining
            .match_indices('.')
            .find(|(index, _)| {
                // A terminal `..` path component is not sentence punctuation.
                (!remaining[..*index].ends_with('.')
                    && remaining[index + 1..]
                        .chars()
                        .next()
                        .is_none_or(char::is_whitespace))
                    || remaining[index + 1..]
                        .get(.."Scope:".len())
                        .is_some_and(|label| label.eq_ignore_ascii_case("scope:"))
            })
            .map_or(remaining.len(), |(index, _)| index + 1);
        let (sentence, rest) = remaining.split_at(end);
        remaining = rest;
        Some(sentence)
    })
}

fn is_single_file_only_directive(line: &str) -> bool {
    let normalized = normalize_text(line);
    [
        "edit only",
        "modify only",
        "change only",
        "only edit",
        "only modify",
        "only change",
    ]
    .iter()
    .any(|phrase| contains_phrase(&normalized, phrase))
}

/// Recognize a complete literal append request, not arbitrary prose about a file.
/// The quoted line supplies a deterministic verification target. Contract lowering
/// and pre-claim validation share this parser; Git/readability/risk checks remain
/// the scheduler's responsibility.
pub(crate) const LITERAL_FILE_EDIT_EXECUTION_WORKFLOW: &str = "Use tools to perform the edit now, before returning the final report. Read the original bytes through the bound execution journal. Preserve those bytes, add a newline separator if needed, and append the requested line with a terminating newline. Verify the unchanged original prefix and exact appended bytes, run git diff --check, and confirm that only the assigned file changed. Journal every command and edit using the parent-bound operation, omitting optional --changed-path so the wrapper derives changes per operation. Read-only verification must not declare earlier edits as changed paths. Return a terminal WorkerReport after execution and verification; if blocked, report failed with the observed evidence.";

pub(crate) fn explicit_existing_file_line_edit_target(text: &str) -> Option<PathBuf> {
    // Only this exact execution/verification suffix is accepted. Arbitrary extra
    // instructions must still fail the literal-only scope recognizer.
    let text = text.trim();
    let text = text
        .strip_suffix(LITERAL_FILE_EDIT_EXECUTION_WORKFLOW)
        .map(str::trim_end)
        .unwrap_or(text);
    let (target, trailing) = if let Some(rest) = strip_ascii_word_prefix(text, "update") {
        let (target, rest) = literal_line_edit_path(rest)?;
        let rest = rest.trim_start();
        let rest = rest
            .strip_prefix(':')
            .or_else(|| strip_ascii_word_prefix(rest, "to"))?
            .trim_start();
        let rest = strip_literal_append_verb(rest)?;
        (target, literal_line_edit_payload(rest)?)
    } else if let Some(rest) = strip_ascii_word_prefix(text, "in") {
        let (target, rest) = literal_line_edit_path(rest)?;
        let rest = rest.trim_start().strip_prefix(',')?.trim_start();
        let rest = strip_literal_append_verb(rest)?;
        (target, literal_line_edit_payload(rest)?)
    } else {
        let rest = strip_literal_append_verb(text)?;
        let rest = literal_line_edit_payload(rest)?;
        let rest = strip_ascii_word_prefix(rest.trim_start(), "to")?;
        literal_line_edit_path(rest)?
    };
    let trailing = trailing.trim();
    let trailing = trailing.strip_prefix('.').unwrap_or(trailing).trim();
    let trailing = trailing.strip_suffix('.').unwrap_or(trailing).trim();
    if !trailing.is_empty() && !trailing.eq_ignore_ascii_case("do not change any other file") {
        return None;
    }
    Some(target)
}

fn strip_literal_append_verb(text: &str) -> Option<&str> {
    ["append", "add"]
        .iter()
        .find_map(|verb| strip_ascii_word_prefix(text, verb))
        .map(str::trim_start)
}

fn literal_line_edit_payload(text: &str) -> Option<&str> {
    let rest = [
        "one final line that reads exactly",
        "one line that reads exactly",
        "exactly one line:",
        "one final line:",
        "one line:",
    ]
    .iter()
    .find_map(|prefix| strip_ascii_word_prefix(text, prefix))
    .unwrap_or(text)
    .trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let (payload, trailing) = quoted_literal_line_edit_token(rest)?;
    if payload.trim().is_empty() {
        return None;
    }
    Some(trailing)
}

fn quoted_literal_line_edit_token(text: &str) -> Option<(&str, &str)> {
    let quote = text.chars().next()?;
    if !matches!(quote, '`' | '\'' | '"') {
        return None;
    }
    let rest = text.get(quote.len_utf8()..)?;
    let end = rest.find(quote)?;
    let token = rest.get(..end)?;
    if token
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    Some((token, rest.get(end + quote.len_utf8()..)?))
}

fn literal_line_edit_path(text: &str) -> Option<(PathBuf, &str)> {
    let text = text.trim_start();
    let (raw, trailing) = if text.starts_with(['`', '\'', '"']) {
        quoted_literal_line_edit_token(text)?
    } else {
        let end = text
            .find(|ch: char| ch.is_whitespace() || matches!(ch, ':' | ','))
            .unwrap_or(text.len());
        let raw = text.get(..end)?;
        (raw.strip_suffix('.').unwrap_or(raw), text.get(end..)?)
    };
    if raw.is_empty()
        || raw.contains(['\\', ':', '`', '\'', '"'])
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || raw
            .split('/')
            .any(|component| matches!(component, "" | "." | ".." | ".git"))
    {
        return None;
    }
    let target = normalize_repo_relative_path(raw).ok()?;
    if is_excluded_planning_path(&target) || crate::repo_map::is_ignored_scan_path(&target) {
        return None;
    }
    Some((target, trailing))
}

fn authoritative_new_file_creation_assignment(
    repo: &Path,
    title: &str,
    body: &str,
    fragments: &[TaskSpecFragment],
    file_set: &BTreeSet<PathBuf>,
    nested_repository_boundaries: &[PathBuf],
) -> Option<TaskAssignmentProposal> {
    let full_text = format!("{title}\n{body}");
    let target = explicit_new_file_creation_target(&full_text)?;
    let only_path =
        safe_missing_new_file_target(repo, &target, file_set, nested_repository_boundaries)?;

    Some(TaskAssignmentProposal {
        id: "assignment-001".to_string(),
        task: fragments
            .iter()
            .map(|fragment| fragment.text.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        fragment_ids: fragments
            .iter()
            .map(|fragment| fragment.id.clone())
            .collect(),
        assigned_paths: vec![only_path],
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        decision_dependencies: Vec::new(),
    })
}

fn explicit_new_file_creation_target(text: &str) -> Option<String> {
    const DIRECTIVES: [&str; 6] = [
        "create a new file",
        "create new file",
        "create a file",
        "create file",
        "add a new file",
        "add new file",
    ];

    let mut parsed_target = None;
    let mut directive_count = 0_usize;
    for line in text.lines() {
        let lowered = line.to_ascii_lowercase();
        for directive in DIRECTIVES {
            let mut search_start = 0_usize;
            while let Some(relative_index) = lowered.get(search_start..)?.find(directive) {
                let index = search_start.checked_add(relative_index)?;
                let directive_end = index.checked_add(directive.len())?;
                search_start = directive_end;
                if !has_phrase_boundaries(&lowered, index, directive_end) {
                    continue;
                }
                if has_blocked_new_file_directive_prefix(line.get(..index)?) {
                    return None;
                }
                directive_count = directive_count.checked_add(1)?;
                if directive_count != 1 {
                    return None;
                }
                let remainder = line.get(directive_end..)?;
                parsed_target = parse_new_file_target(remainder);
            }
        }
    }
    if directive_count != 1 {
        return None;
    }
    let target = parsed_target?;

    let mentioned_paths = extract_path_like_tokens(text);
    if mentioned_paths.len() > 1
        || mentioned_paths
            .first()
            .is_some_and(|mentioned| mentioned != &target)
    {
        return None;
    }
    Some(target)
}

fn has_blocked_new_file_directive_prefix(prefix: &str) -> bool {
    let current_sentence = prefix
        .rfind(['.', '!'])
        .and_then(|idx| prefix.get(idx + 1..))
        .unwrap_or(prefix);
    if current_sentence.contains('?') {
        return true;
    }
    let lowered = current_sentence.to_ascii_lowercase();
    if lowered.contains("n't") || lowered.contains("n\u{2019}t") {
        return true;
    }
    let normalized = lowered.replace(['\'', '\u{2018}', '\u{2019}'], "");
    let mut words = normalized
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .peekable();
    while matches!(words.peek().copied(), Some("please" | "also" | "then")) {
        words.next();
    }
    if words
        .peek()
        .copied()
        .is_some_and(|word| CREATABLE_FRAGMENT_LEADING_READ_ONLY_VERBS.contains(&word))
    {
        return true;
    }
    words.any(|word| {
        READ_ONLY_REQUESTS.contains(&word)
            || CREATABLE_FRAGMENT_EXTRA_BLOCKERS.contains(&word)
            || matches!(
                word,
                "no" | "not"
                    | "never"
                    | "none"
                    | "neither"
                    | "nor"
                    | "cannot"
                    | "cant"
                    | "dont"
                    | "doesnt"
                    | "didnt"
                    | "shouldnt"
                    | "mustnt"
                    | "wont"
                    | "wouldnt"
                    | "couldnt"
                    | "isnt"
                    | "arent"
                    | "without"
                    | "avoid"
                    | "avoiding"
                    | "refrain"
                    | "forbid"
                    | "forbidden"
                    | "prohibit"
                    | "prohibited"
                    | "disallowed"
                    | "banned"
                    | "stop"
                    | "skip"
                    | "skipping"
                    | "omit"
                    | "omitting"
                    | "instead"
                    | "rather"
                    | "hypothetical"
                    | "hypothetically"
            )
    })
}

fn has_phrase_boundaries(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let is_word_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let starts_at_boundary = start == 0
        || bytes
            .get(start.saturating_sub(1))
            .is_some_and(|byte| !is_word_byte(*byte));
    let ends_at_boundary = bytes.get(end).is_none_or(|byte| !is_word_byte(*byte));
    starts_at_boundary && ends_at_boundary
}

fn parse_new_file_target(remainder: &str) -> Option<String> {
    let mut remainder = remainder.trim_start();
    let mut explicitly_named = false;
    for label in ["named", "called", "at"] {
        if let Some(stripped) = strip_ascii_word_prefix(remainder, label) {
            remainder = stripped.trim_start();
            explicitly_named = true;
            break;
        }
    }

    let (raw_target, trailing) = match remainder.chars().next()? {
        quote @ ('`' | '\'' | '"') => {
            let quoted = remainder.get(quote.len_utf8()..)?;
            let closing = quoted.find(quote)?;
            (
                quoted.get(..closing)?,
                quoted.get(closing + quote.len_utf8()..)?,
            )
        }
        _ => match remainder.find(char::is_whitespace) {
            Some(end) => (remainder.get(..end)?, remainder.get(end..)?),
            None => (remainder, ""),
        },
    };
    let target = normalize_creation_target_token(raw_target)?;
    if !explicitly_named && !looks_like_repo_relative_path(&target) {
        return None;
    }
    let trailing = trailing.trim_start();
    let trailing =
        if let Some(remainder) = strip_ascii_word_prefix(trailing, "at the repository root") {
            if Path::new(&target).components().count() != 1 {
                return None;
            }
            remainder.trim_start()
        } else {
            trailing
        };
    if trailing.starts_with(',')
        || trailing.starts_with(';')
        || (!trailing.is_empty()
            && !["containing", "with", "whose", "that", "which", "to"]
                .iter()
                .any(|prefix| strip_ascii_word_prefix(trailing, prefix).is_some()))
    {
        return None;
    }
    Some(target)
}

fn strip_ascii_word_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let candidate = value.get(..prefix.len())?;
    if !candidate.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let remainder = value.get(prefix.len()..)?;
    if remainder
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return None;
    }
    Some(remainder)
}

fn normalize_creation_target_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|ch: char| {
        matches!(
            ch,
            ',' | ';' | ':' | ')' | '(' | '[' | ']' | '{' | '}' | '!'
        )
    });
    if trimmed.is_empty() {
        return None;
    }
    let trimmed = match trimmed.strip_suffix('.') {
        Some(stripped) if looks_like_repo_relative_path(stripped) => stripped,
        _ => trimmed,
    };
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn safe_missing_new_file_target(
    repo: &Path,
    target: &str,
    file_set: &BTreeSet<PathBuf>,
    nested_repository_boundaries: &[PathBuf],
) -> Option<PathBuf> {
    if target.ends_with('/')
        || target.ends_with('\\')
        || target.contains('\\')
        || target
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
    {
        return None;
    }
    let target_path = Path::new(target);
    if target_path.is_absolute() || target.as_bytes().get(1).is_some_and(|byte| *byte == b':') {
        return None;
    }
    let normalized = normalize_repo_relative_path(target_path).ok()?;
    if normalized.as_os_str().is_empty()
        || is_protected_new_file_path(&normalized)
        || file_set.contains(&normalized)
        || nested_repository_boundaries
            .iter()
            .any(|boundary| normalized.starts_with(boundary))
    {
        return None;
    }

    match fs::symlink_metadata(repo.join(&normalized)) {
        Ok(_) => return None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    safe_new_file_parent(repo, &normalized).then_some(normalized)
}

/// Apply the existing protected/ignored roots to every ASCII-folded suffix.
/// Keep this stricter policy confined to new files; inventory-backed edits use
/// the existing path resolution rules.
pub(crate) fn is_protected_new_file_path(path: &Path) -> bool {
    let folded = PathBuf::from(path.as_os_str().to_ascii_lowercase());
    let mut components = folded.components();
    loop {
        let suffix = components.as_path();
        if is_excluded_planning_path(suffix) || crate::repo_map::is_ignored_scan_path(suffix) {
            return true;
        }
        if components.next().is_none() {
            return false;
        }
    }
}

/// Recheck disk parents at planning and preclaim time, including resolved paths
/// on filesystems with aliases that lexical path checks cannot identify.
pub(crate) fn safe_new_file_parent(repo: &Path, target: &Path) -> bool {
    let Some(relative_parent) = target.parent() else {
        return false;
    };
    let Ok(root) = repo.canonicalize() else {
        return false;
    };
    let Ok(resolved_parent) = repo.join(relative_parent).canonicalize() else {
        return false;
    };
    let Ok(resolved_relative) = resolved_parent.strip_prefix(&root) else {
        return false;
    };
    if is_protected_new_file_path(resolved_relative) {
        return false;
    }

    let mut parent = Some(relative_parent);
    while let Some(relative) = parent {
        if relative.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(repo.join(relative)) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            _ => return false,
        }
        parent = relative.parent();
    }
    true
}

fn has_hidden_path_component(path: &Path) -> bool {
    path.components().any(|component| {
        component
            .as_os_str()
            .to_str()
            .is_none_or(|part| part.starts_with('.'))
    })
}

fn promote_explicit_creatable_fragment_paths(
    repo: &Path,
    fragment_text: &str,
    named: &mut NamedPathMatch,
    file_set: &BTreeSet<PathBuf>,
    nested_repository_boundaries: &[PathBuf],
) {
    if named.unresolved.is_empty() {
        return;
    }
    let mut extracted_tokens: BTreeSet<String> = extract_path_tokens(fragment_text, Some(file_set))
        .into_iter()
        .collect();
    extracted_tokens.extend(named.unresolved.iter().cloned());
    let creation_targets = extract_fragment_creation_targets(fragment_text, &extracted_tokens);
    if creation_targets.is_empty() {
        return;
    }
    let mut remaining_unresolved = Vec::with_capacity(named.unresolved.len());
    for token in std::mem::take(&mut named.unresolved) {
        let explicitly_targeted = (creation_targets.file_directive_targets.contains(&token)
            && !is_ambiguous_bare_filename(&token, file_set))
            || (token.contains('/') && creation_targets.subject_in_path_targets.contains(&token));
        if explicitly_targeted {
            if let Some(creatable) = safe_creatable_fragment_new_file_target(
                repo,
                &token,
                file_set,
                nested_repository_boundaries,
            ) {
                named.resolved.insert(creatable);
                continue;
            }
        }
        remaining_unresolved.push(token);
    }
    named.unresolved = remaining_unresolved;
}

fn safe_creatable_fragment_new_file_target(
    repo: &Path,
    token: &str,
    file_set: &BTreeSet<PathBuf>,
    nested_repository_boundaries: &[PathBuf],
) -> Option<PathBuf> {
    if !is_plain_new_file_name(token) {
        return None;
    }
    let normalized =
        safe_missing_new_file_target(repo, token, file_set, nested_repository_boundaries)?;
    if has_hidden_path_component(&normalized) || looks_like_sibling_typo(&normalized, file_set) {
        return None;
    }
    let key = portable_path_key(&normalized)?;
    if file_set.iter().any(|existing| {
        portable_path_key(existing).is_some_and(|existing_key| {
            existing_key
                .strip_prefix(&key)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }) {
        return None;
    }
    Some(normalized)
}

fn looks_like_sibling_typo(candidate: &Path, file_set: &BTreeSet<PathBuf>) -> bool {
    let Some(candidate_name) = candidate
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_lowercase)
    else {
        return false;
    };
    let candidate_stem = candidate
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::to_lowercase);
    let candidate_ext = candidate
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_lowercase);
    let candidate_parent = candidate.parent();
    let candidate_parent_key = candidate_parent.and_then(portable_path_key);

    file_set.iter().any(|existing| {
        let existing_parent = existing.parent();
        let same_parent = existing_parent == candidate_parent
            || matches!(
                (
                    &candidate_parent_key,
                    existing_parent.and_then(portable_path_key),
                ),
                (Some(cand_key), Some(existing_key)) if cand_key == &existing_key
            );
        if !same_parent {
            return false;
        }
        let Some(existing_name) = existing
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_lowercase)
        else {
            return false;
        };
        let existing_stem = existing
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::to_lowercase);
        let existing_ext = existing
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_lowercase);
        let distinct_extension_pair = matches!(
            (
                candidate_stem.as_deref(),
                existing_stem.as_deref(),
                candidate_ext.as_deref(),
                existing_ext.as_deref(),
            ),
            (
                Some(cand_stem),
                Some(exist_stem),
                Some(cand_ext),
                Some(exist_ext),
            ) if !cand_stem.is_empty()
                && cand_stem == exist_stem
                && !cand_ext.is_empty()
                && !exist_ext.is_empty()
                && cand_ext != exist_ext
        );
        if distinct_extension_pair {
            return false;
        }
        if is_damerau_levenshtein_within_one(&candidate_name, &existing_name) {
            return true;
        }
        if candidate_ext.is_some() && candidate_ext == existing_ext {
            if let (Some(cand_stem), Some(exist_stem)) =
                (candidate_stem.as_deref(), existing_stem.as_deref())
            {
                return is_damerau_levenshtein_within_one(cand_stem, exist_stem);
            }
        }
        false
    })
}

fn is_damerau_levenshtein_within_one(a: &str, b: &str) -> bool {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let len_a = a_chars.len();
    let len_b = b_chars.len();
    if len_a.abs_diff(len_b) > 1 {
        return false;
    }
    let common_prefix = a_chars
        .iter()
        .zip(&b_chars)
        .take_while(|(ca, cb)| ca == cb)
        .count();
    if common_prefix == len_a && common_prefix == len_b {
        return true;
    }
    if len_a == len_b {
        if a_chars.get(common_prefix + 1..) == b_chars.get(common_prefix + 1..) {
            return true;
        }
        if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) = (
            a_chars.get(common_prefix),
            a_chars.get(common_prefix + 1),
            b_chars.get(common_prefix),
            b_chars.get(common_prefix + 1),
        ) {
            return a0 == b1
                && a1 == b0
                && a_chars.get(common_prefix + 2..) == b_chars.get(common_prefix + 2..);
        }
        return false;
    }
    let (longer, shorter) = if len_a > len_b {
        (&a_chars, &b_chars)
    } else {
        (&b_chars, &a_chars)
    };
    longer.get(common_prefix + 1..) == shorter.get(common_prefix..)
}

fn is_ambiguous_bare_filename(token: &str, file_set: &BTreeSet<PathBuf>) -> bool {
    let path = Path::new(token);
    if path.components().count() != 1 {
        return false;
    }
    file_set
        .iter()
        .filter(|file| {
            file.file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(path.as_os_str()))
        })
        .take(2)
        .count()
        > 1
}

#[derive(Default)]
struct FragmentCreationTargets {
    file_directive_targets: BTreeSet<String>,
    subject_in_path_targets: BTreeSet<String>,
}

impl FragmentCreationTargets {
    fn is_empty(&self) -> bool {
        self.file_directive_targets.is_empty() && self.subject_in_path_targets.is_empty()
    }
}

/// Additional fragment-wide blockers for deterministic new-file promotion:
/// conditional, hypothetical, alternative, interrogative, and refusal words
/// beyond `NAMED_FILE_GOAL_BLOCKERS`, `READ_ONLY_REQUESTS`, and `SOURCE_WORDS`.
const CREATABLE_FRAGMENT_EXTRA_BLOCKERS: &[&str] = &[
    "assuming",
    "could",
    "denied",
    "deny",
    "disallow",
    "how",
    "if",
    "maybe",
    "might",
    "non",
    "nongoal",
    "nongoals",
    "or",
    "outofscope",
    "perhaps",
    "possibly",
    "potentially",
    "prevent",
    "preventing",
    "refuse",
    "refusing",
    "reject",
    "rejecting",
    "should",
    "suppose",
    "unless",
    "what",
    "whether",
    "who",
    "whose",
    "why",
    "would",
];

/// Sentence-leading verbs that indicate read-only or exploratory requests
/// (beyond `READ_ONLY_REQUESTS`), even without a trailing `?`.
const CREATABLE_FRAGMENT_LEADING_READ_ONLY_VERBS: &[&str] = &[
    "ask",
    "assess",
    "check",
    "checking",
    "confirm",
    "consider",
    "determine",
    "evaluate",
    "explore",
    "find",
    "list",
    "look",
    "print",
    "read",
    "search",
    "see",
    "show",
    "verify",
    "view",
    "wonder",
];

/// Comparison, citation, or reference words disallowed inside the `<subject>`
/// phrase of `add|create|implement <subject> in|at <path>` (in addition to
/// `SOURCE_WORDS`, `NAMED_FILE_GOAL_BLOCKERS`, `FILE_RELATIONS`,
/// `READ_ONLY_REQUESTS`, and `QUESTION_OBJECTS`).
const CREATION_SUBJECT_CITATION_OR_REFERENCE_WORDS: &[&str] = &[
    "another",
    "as",
    "at",
    "caused",
    "cited",
    "clone",
    "cloned",
    "copied",
    "copies",
    "copy",
    "current",
    "declared",
    "defined",
    "described",
    "documented",
    "duplicate",
    "existing",
    "filed",
    "former",
    "found",
    "from",
    "implemented",
    "in",
    "latter",
    "like",
    "listed",
    "located",
    "matched",
    "matching",
    "mentioned",
    "mirrored",
    "modeled",
    "modelled",
    "noted",
    "observed",
    "occurring",
    "one",
    "ones",
    "original",
    "other",
    "present",
    "previous",
    "prior",
    "quoted",
    "raised",
    "referenced",
    "referencing",
    "reported",
    "reproduced",
    "same",
    "seen",
    "shown",
    "similar",
    "stored",
    "tracked",
    "triggered",
    "used",
];

fn extract_fragment_creation_targets(
    fragment_text: &str,
    extracted_tokens: &BTreeSet<String>,
) -> FragmentCreationTargets {
    const MAX_CREATION_SUBJECT_WORDS: usize = 12;

    let (sentences, quotes_closed) = goal_sentences(fragment_text);
    if !quotes_closed
        || fragment_blocks_creatable_paths(fragment_text, &sentences, extracted_tokens)
    {
        return FragmentCreationTargets::default();
    }

    let mut result = FragmentCreationTargets::default();
    for sentence in &sentences {
        if sentence.is_empty() {
            continue;
        }
        for index in 0..sentence.len() {
            let Some(verb_word) = sentence.get(index) else {
                break;
            };
            if verb_word.quoted || verb_word.raw.ends_with([',', ';', ':', '.', '!', '?']) {
                continue;
            }
            let verb = verb_word.plain();
            let verb = verb.trim_matches(['*', '_']);
            if !matches!(verb, "create" | "add" | "implement") {
                continue;
            }
            if !has_allowed_creation_verb_prefix(sentence, index, extracted_tokens) {
                continue;
            }

            // Form (a): explicit file creation directive
            // `create|add [a|an|the] [new] file|files [named|called|at|in] <path> ...`
            if matches!(verb, "create" | "add") {
                let mut cursor = index.saturating_add(1);
                if plain_unquoted_word(sentence, cursor)
                    .is_some_and(|word| matches!(word.as_str(), "a" | "an" | "the"))
                {
                    cursor = cursor.saturating_add(1);
                }
                if plain_unquoted_word(sentence, cursor).is_some_and(|word| word == "new") {
                    cursor = cursor.saturating_add(1);
                }
                if sentence.get(cursor).is_some_and(|word| {
                    !word.quoted
                        && !word.raw.ends_with([',', ';', '.', '!', '?'])
                        && matches!(word.plain().trim_matches(['*', '_']), "file" | "files")
                }) {
                    cursor = cursor.saturating_add(1);
                    if plain_unquoted_word(sentence, cursor).is_some_and(|word| {
                        matches!(word.as_str(), "named" | "called" | "at" | "in")
                    }) {
                        cursor = cursor.saturating_add(1);
                    }
                    let targets = collect_creation_target_list(sentence, cursor, extracted_tokens);
                    if !targets.is_empty() {
                        result.file_directive_targets.extend(targets);
                        continue;
                    }
                }
            }

            // Form (b): explicit subject creation in/at a path
            // `add|create|implement [a|an|the] <subject> in|at <path> ...`
            let mut cursor = index.saturating_add(1);
            if plain_unquoted_word(sentence, cursor)
                .is_some_and(|word| matches!(word.as_str(), "a" | "an" | "the"))
            {
                cursor = cursor.saturating_add(1);
            }
            let subject_start = cursor;
            let mut subject_words = 0_usize;
            while let Some(word) = sentence.get(cursor) {
                if subject_words > MAX_CREATION_SUBJECT_WORDS || word.quoted {
                    break;
                }
                let plain = word.plain();
                let plain_trimmed = plain.trim_matches(['*', '_']);
                if !word.raw.ends_with([',', ';', ':', '.', '!', '?'])
                    && matches!(plain_trimmed, "in" | "at")
                {
                    if subject_words > 0
                        && is_valid_creation_subject_phrase(
                            sentence.get(subject_start..cursor).unwrap_or_default(),
                            extracted_tokens,
                        )
                    {
                        let targets = collect_creation_target_list(
                            sentence,
                            cursor.saturating_add(1),
                            extracted_tokens,
                        );
                        result.subject_in_path_targets.extend(targets);
                    }
                    break;
                }
                if word.raw.ends_with([',', ';', ':', '.', '!', '?'])
                    || plain_trimmed.is_empty()
                    || is_creation_subject_clause_breaker(plain_trimmed)
                    || is_extracted_path_word(word, extracted_tokens)
                {
                    break;
                }
                subject_words = subject_words.saturating_add(1);
                cursor = cursor.saturating_add(1);
            }
        }
    }
    result
}

fn is_extracted_path_word(word: &GoalWord<'_>, extracted_tokens: &BTreeSet<String>) -> bool {
    extract_creation_target_from_word(word).is_some_and(|token| extracted_tokens.contains(&token))
        || normalize_path_token(word.raw.trim_end_matches('?'))
            .is_some_and(|token| extracted_tokens.contains(&token))
}

fn plain_fragment_words(sentence: &[GoalWord<'_>], extracted_tokens: &BTreeSet<String>) -> String {
    let mut plain = String::from(" ");
    for word in sentence
        .iter()
        .filter(|word| !is_extracted_path_word(word, extracted_tokens))
    {
        let lower = word
            .raw
            .to_ascii_lowercase()
            .replace(['\'', '\u{2018}', '\u{2019}'], "");
        for part in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            if !part.is_empty() {
                plain.push_str(part);
                plain.push(' ');
            }
        }
    }
    plain
}

fn has_disallowed_creatable_control_chars(text: &str) -> bool {
    text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{0085}')
    })
}

fn word_has_disallowed_non_ascii(word: &GoalWord<'_>, extracted_tokens: &BTreeSet<String>) -> bool {
    if !word.raw.chars().any(|c| c.is_alphabetic() && !c.is_ascii()) {
        return false;
    }
    !normalize_path_token(word.raw.trim_end_matches('?'))
        .is_some_and(|token| extracted_tokens.contains(&token))
}

fn spec_blocks_creatable_paths(
    title: &str,
    body: &str,
    fragments: &[TaskSpecFragment],
    named_scopes: &[NamedPathMatch],
    file_set: &BTreeSet<PathBuf>,
) -> bool {
    if has_disallowed_creatable_control_chars(title) || has_disallowed_creatable_control_chars(body)
    {
        return true;
    }
    let mut all_extracted_tokens: BTreeSet<String> = extract_path_tokens(title, Some(file_set))
        .into_iter()
        .chain(extract_path_tokens(body, Some(file_set)))
        .collect();
    for (fragment, named) in fragments.iter().zip(named_scopes) {
        all_extracted_tokens.extend(extract_path_tokens(&fragment.text, Some(file_set)));
        all_extracted_tokens.extend(named.unresolved.iter().cloned());
    }
    if spec_section_blocks_creatable_paths(title, &all_extracted_tokens)
        || spec_section_blocks_creatable_paths(body, &all_extracted_tokens)
    {
        return true;
    }
    fragments.iter().any(|fragment| {
        let (sentences, quotes_closed) = goal_sentences(&fragment.text);
        !quotes_closed
            || fragment_blocks_creatable_paths(&fragment.text, &sentences, &all_extracted_tokens)
    })
}

fn spec_section_blocks_creatable_paths(section: &str, extracted_tokens: &BTreeSet<String>) -> bool {
    if has_disallowed_creatable_control_chars(section) {
        return true;
    }
    if section.trim().is_empty() {
        return false;
    }
    let (_, quotes_closed) = goal_sentences(section);
    if !quotes_closed {
        return true;
    }
    let mut at_block_start = true;
    for raw_line in section.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            at_block_start = true;
            continue;
        }
        let is_heading = trimmed.starts_with('#');
        let (line_text, starts_fragment) = strip_markdown_fragment_marker(trimmed);
        let check_leading_verbs = at_block_start || starts_fragment;
        let (sentences, _) = goal_sentences(line_text);
        if fragment_blocks_creatable_paths_inner(
            line_text,
            &sentences,
            extracted_tokens,
            check_leading_verbs,
        ) {
            return true;
        }
        at_block_start = is_heading;
    }
    false
}

fn fragment_blocks_creatable_paths(
    fragment_text: &str,
    sentences: &[Vec<GoalWord<'_>>],
    extracted_tokens: &BTreeSet<String>,
) -> bool {
    fragment_blocks_creatable_paths_inner(fragment_text, sentences, extracted_tokens, true)
}

fn fragment_blocks_creatable_paths_inner(
    fragment_text: &str,
    sentences: &[Vec<GoalWord<'_>>],
    extracted_tokens: &BTreeSet<String>,
    check_leading_verbs: bool,
) -> bool {
    if has_disallowed_creatable_control_chars(fragment_text) {
        return true;
    }
    for sentence in sentences {
        if sentence.is_empty() || confirms_exact_scope(sentence) {
            continue;
        }
        if sentence.iter().any(|word| {
            let lower = word.raw.to_ascii_lowercase();
            lower.contains('?')
                || word_has_disallowed_non_ascii(word, extracted_tokens)
                || (!is_extracted_path_word(word, extracted_tokens)
                    && (lower.contains("n't") || lower.contains("n\u{2019}t")))
        }) {
            return true;
        }
        let plain = plain_fragment_words(sentence, extracted_tokens);
        if NAMED_FILE_GOAL_BLOCKERS
            .iter()
            .any(|blocker| plain.contains(&format!(" {blocker} ")))
        {
            return true;
        }
        if plain.split_whitespace().any(|word| {
            READ_ONLY_REQUESTS.contains(&word)
                || SOURCE_WORDS.contains(&word)
                || CREATABLE_FRAGMENT_EXTRA_BLOCKERS.contains(&word)
        }) {
            return true;
        }
        if check_leading_verbs {
            let mut lead_words = plain.split_whitespace();
            let first_non_polite = loop {
                match lead_words.next() {
                    Some("please" | "also" | "then") => continue,
                    other => break other,
                }
            };
            if first_non_polite
                .is_some_and(|word| CREATABLE_FRAGMENT_LEADING_READ_ONLY_VERBS.contains(&word))
            {
                return true;
            }
        }
    }
    false
}

fn plain_unquoted_word(sentence: &[GoalWord<'_>], index: usize) -> Option<String> {
    let word = sentence.get(index)?;
    if word.quoted || word.raw.ends_with([',', ';', ':', '.', '!', '?']) {
        return None;
    }
    let plain = word.plain();
    let trimmed = plain.trim_matches(['*', '_']);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn has_allowed_creation_verb_prefix(
    sentence: &[GoalWord<'_>],
    verb_index: usize,
    extracted_tokens: &BTreeSet<String>,
) -> bool {
    let Some(prefix) = sentence.get(..verb_index) else {
        return false;
    };
    if prefix.is_empty() {
        return true;
    }
    if prefix.iter().any(|word| word.raw.ends_with([':', '?'])) {
        return false;
    }

    // Peel optional polite/sequence modifiers immediately preceding the verb.
    let mut end = prefix.len();
    let mut saw_then = false;
    let mut peeled_modifiers = 0_usize;
    while end > 0 && peeled_modifiers < 2 {
        let Some(word) = prefix.get(end - 1) else {
            break;
        };
        if word.quoted || word.raw.ends_with([';', ':', '.', '!', '?']) {
            break;
        }
        let plain = word.plain();
        let plain_trimmed = plain.trim_matches(['*', '_']);
        if matches!(plain_trimmed, "please" | "also" | "then") {
            if plain_trimmed == "then" {
                saw_then = true;
            }
            end -= 1;
            peeled_modifiers += 1;
        } else {
            break;
        }
    }

    // Start of fragment/sentence with optional polite/sequence lead-in.
    if end == 0 {
        return true;
    }

    // Clause boundary (`and`, `&`, `then`, `,`, or `;`) after preceding
    // non-blocked imperative clause(s).
    let mut has_clause_boundary = saw_then;
    if let Some(last) = prefix.get(end - 1) {
        if !last.quoted && !last.raw.ends_with([',', ';', ':', '.', '!', '?']) {
            let plain = last.plain();
            let plain_trimmed = plain.trim_matches(['*', '_']);
            if matches!(plain_trimmed, "and" | "&") {
                has_clause_boundary = true;
                end -= 1;
            }
        }
    }
    if end > 0
        && prefix
            .get(end - 1)
            .is_some_and(|last| !last.quoted && last.raw.ends_with([',', ';']))
    {
        has_clause_boundary = true;
    }
    if !has_clause_boundary || end == 0 {
        return false;
    }

    let Some(preceding) = prefix.get(..end) else {
        return false;
    };
    let mut clause_start = 0_usize;
    let mut first_clause = true;
    for (idx, word) in preceding.iter().enumerate() {
        let is_last = idx + 1 == preceding.len();
        let ends_subclause = !word.quoted && word.raw.ends_with([',', ';']);
        if ends_subclause || is_last {
            let Some(clause) = preceding.get(clause_start..=idx) else {
                return false;
            };
            if !is_allowed_preceding_imperative_clause(clause, first_clause, extracted_tokens) {
                return false;
            }
            clause_start = idx + 1;
            first_clause = false;
        }
    }
    true
}

fn is_allowed_preceding_imperative_clause(
    clause: &[GoalWord<'_>],
    is_first_clause: bool,
    extracted_tokens: &BTreeSet<String>,
) -> bool {
    let mut index = 0_usize;
    if !is_first_clause {
        if let Some(word) = clause.get(index) {
            if !word.quoted && matches!(word.plain().trim_matches(['*', '_']), "and" | "&") {
                index += 1;
            }
        }
    }
    let mut skipped_polite = 0_usize;
    while skipped_polite < 2 {
        let Some(word) = clause.get(index) else {
            break;
        };
        if !word.quoted
            && matches!(
                word.plain().trim_matches(['*', '_']),
                "please" | "also" | "then"
            )
        {
            index += 1;
            skipped_polite += 1;
        } else {
            break;
        }
    }
    let Some(head) = clause.get(index) else {
        return false;
    };
    if head.quoted {
        return false;
    }
    if !is_first_clause
        && index + 1 == clause.len()
        && is_extracted_path_word(head, extracted_tokens)
    {
        return true;
    }
    if head.raw.ends_with([',', ';', ':', '.', '!', '?']) {
        return false;
    }
    let head_plain = head.plain();
    let head_trimmed = head_plain.trim_matches(['*', '_']);
    is_allowed_imperative_clause_verb(head_trimmed)
}

fn is_allowed_imperative_clause_verb(verb: &str) -> bool {
    is_edit_verb(verb)
        || matches!(
            verb,
            "create"
                | "register"
                | "wire"
                | "export"
                | "expose"
                | "move"
                | "rename"
                | "extract"
                | "split"
                | "merge"
                | "enable"
                | "configure"
                | "integrate"
                | "connect"
                | "hook"
                | "port"
                | "migrate"
                | "write"
                | "generate"
                | "build"
                | "make"
                | "use"
        )
}

fn is_valid_creation_subject_phrase(
    subject: &[GoalWord<'_>],
    extracted_tokens: &BTreeSet<String>,
) -> bool {
    if subject.is_empty() {
        return false;
    }
    let plain = plain_fragment_words(subject, extracted_tokens);
    if NAMED_FILE_GOAL_BLOCKERS
        .iter()
        .any(|blocker| plain.contains(&format!(" {blocker} ")))
    {
        return false;
    }
    !plain.split_whitespace().any(|word| {
        SOURCE_WORDS.contains(&word)
            || FILE_RELATIONS.contains(&word)
            || READ_ONLY_REQUESTS.contains(&word)
            || QUESTION_OBJECTS.contains(&word)
            || CREATABLE_FRAGMENT_EXTRA_BLOCKERS.contains(&word)
            || CREATION_SUBJECT_CITATION_OR_REFERENCE_WORDS.contains(&word)
    })
}

fn collect_creation_target_list(
    sentence: &[GoalWord<'_>],
    start: usize,
    extracted_tokens: &BTreeSet<String>,
) -> Vec<String> {
    let mut targets = Vec::new();
    let mut index = start;
    while let Some(word) = sentence.get(index) {
        let Some(token) =
            extract_creation_target_from_word(word).filter(|tok| extracted_tokens.contains(tok))
        else {
            break;
        };
        targets.push(token);
        let next_is_conjunction = sentence.get(index.saturating_add(1)).is_some_and(|next| {
            !next.quoted && matches!(next.raw.to_ascii_lowercase().as_str(), "and" | "&")
        });
        let next_index = index
            .saturating_add(1)
            .saturating_add(usize::from(next_is_conjunction));
        if !(next_is_conjunction || word.ends_with_comma()) {
            break;
        }
        let next_is_path = sentence
            .get(next_index)
            .and_then(extract_creation_target_from_word)
            .is_some_and(|tok| extracted_tokens.contains(&tok));
        if !next_is_path {
            break;
        }
        index = next_index;
    }
    targets
}

fn extract_creation_target_from_word(word: &GoalWord<'_>) -> Option<String> {
    if word.quoted {
        return None;
    }
    let mut raw = word.raw.trim_end_matches([',', ';', ':', '!', '?']).trim();
    raw = raw
        .strip_suffix('.')
        .filter(|stem| !stem.ends_with('.'))
        .unwrap_or(raw);
    if let Some((label, _destination)) =
        raw.strip_suffix(')').and_then(|link| link.split_once("]("))
    {
        raw = label.trim_start_matches('[');
    }
    loop {
        let stripped = raw
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
            .or_else(|| {
                raw.strip_prefix('[')
                    .and_then(|inner| inner.strip_suffix(']'))
            })
            .or_else(|| {
                raw.strip_prefix("**")
                    .and_then(|inner| inner.strip_suffix("**"))
            })
            .or_else(|| {
                raw.strip_prefix('*')
                    .and_then(|inner| inner.strip_suffix('*'))
            })
            .or_else(|| {
                raw.strip_prefix('`')
                    .and_then(|inner| inner.strip_suffix('`'))
            })
            .or_else(|| {
                raw.strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
            })
            .or_else(|| {
                raw.strip_prefix('\'')
                    .and_then(|inner| inner.strip_suffix('\''))
            })
            .or_else(|| {
                raw.strip_prefix('\u{2018}')
                    .and_then(|inner| inner.strip_suffix('\u{2019}'))
            });
        match stripped {
            Some(inner) => raw = inner,
            None => break,
        }
    }
    raw = raw
        .strip_suffix('.')
        .filter(|stem| !stem.ends_with('.'))
        .unwrap_or(raw);
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.starts_with("./")
        || raw.contains("/./")
        || raw.contains("..")
        || raw.contains('\\')
        || raw.ends_with("'s")
        || raw.ends_with("\u{2019}s")
        || raw.contains(['`', '"', '\'', '(', ')', ':'])
        || raw.contains("#L")
    {
        return None;
    }
    normalize_plain_path_token(raw)
}

fn is_creation_subject_clause_breaker(word: &str) -> bool {
    matches!(
        word,
        "and"
            | "&"
            | "or"
            | "but"
            | "then"
            | "while"
            | "when"
            | "where"
            | "if"
            | "unless"
            | "because"
            | "although"
            | "though"
            | "that"
            | "which"
            | "who"
            | "whose"
            | "so"
            | "before"
            | "after"
            | "without"
            | "except"
            | "excluding"
            | "instead"
            | "rather"
            | "vs"
            | "versus"
            | "to"
            | "from"
            | "into"
            | "onto"
            | "by"
            | "about"
            | "against"
            | "under"
            | "over"
            | "between"
            | "through"
            | "across"
            | "per"
            | "via"
            | "edit"
            | "update"
            | "modify"
            | "fix"
            | "repair"
            | "refactor"
            | "rewrite"
            | "change"
            | "adjust"
            | "correct"
            | "improve"
            | "harden"
            | "simplify"
            | "tighten"
            | "delete"
            | "remove"
            | "drop"
            | "strip"
            | "inspect"
            | "review"
            | "audit"
            | "analyze"
            | "analyse"
            | "explain"
            | "describe"
            | "register"
            | "wire"
            | "export"
            | "import"
            | "move"
            | "rename"
            | "copy"
            | "not"
            | "never"
            | "no"
            | "dont"
            | "don't"
            | "don\u{2019}t"
            | "cannot"
            | "can't"
            | "can\u{2019}t"
            | "avoid"
            | "skip"
            | "omit"
            | "ignore"
            | "leave"
            | "keep"
    )
}

pub fn propose_task_decomposition_with_optional_provider(
    repo: &Path,
    title: &str,
    body: &str,
    provider: Option<&mut dyn LlmProvider>,
    config: &ProviderPlanningConfig,
) -> Result<TaskPlanningSession> {
    match provider {
        Some(provider) => {
            propose_task_decomposition_with_provider(repo, title, body, provider, config)
        }
        None => Ok(TaskPlanningSession {
            proposal: propose_task_decomposition(repo, title, body)?,
            source: TaskPlanningSource::Heuristic,
            provider_id: None,
            model: None,
            provider_usage: Usage::default(),
            replans_used: 0,
            completed_fragment_ids: BTreeSet::new(),
            completed_assignments: Vec::new(),
            provider_assignment_tree: Vec::new(),
            assignment_dependencies: BTreeMap::new(),
            dependency_waves: Vec::new(),
            refinement_requested_ids: BTreeSet::new(),
        }),
    }
}

pub fn propose_task_decomposition_with_provider<P: LlmProvider + ?Sized>(
    repo: &Path,
    title: &str,
    body: &str,
    provider: &mut P,
    config: &ProviderPlanningConfig,
) -> Result<TaskPlanningSession> {
    validate_provider_planning_config(config)?;
    let fragments = task_spec_fragments(title, body)?;
    let RepositoryFileInventory {
        files,
        nested_repository_boundaries,
    } = collect_repo_file_inventory(repo)
        .context("repository inventory failed while preparing provider task decomposition")?;
    let allowed_fragment_ids = fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .collect::<BTreeSet<_>>();
    let self_explore = config.inventory_mode == ProviderInventoryMode::SelfExplore;
    let semantic_inventory = if self_explore {
        ProviderSemanticInventory::default()
    } else {
        collect_provider_semantic_inventory(repo, &files)
    };
    let declared_design_decisions =
        declared_design_decisions_from_fragments(&fragments, Some(&allowed_fragment_ids))?;
    let payload = if self_explore {
        self_explore_payload(config, &fragments, &declared_design_decisions, &files)
    } else {
        serde_json::json!({
        "operation": "propose",
        "response_schema": {
            "assignments": [{
                "id": "non-empty unique string",
                "task": "bounded implementation task",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": ["repository/relative/file"],
                "semantic_symbols": ["crate::module::symbol"],
                "semantic_modules": ["crate::module"],
                "decision_dependencies": ["question.key"],
                "depends_on": ["optional-prerequisite-assignment-id"],
                "needs_refinement": false,
                "child_assignments": ["recursive assignment objects with this same schema"]
            }]
        },
        "bounds": {
            "max_child_assignments": config.max_child_assignments,
            "max_depth": config.max_depth,
            "depth_semantics": "root assignments are depth 1; direct children are depth 2"
        },
        "requirements": [
            "Return only the JSON object in WorkProposal.summary.",
            "Use only supplied fragment ids, repository file paths, semantic modules, and semantic symbols.",
            "Every assignment must own at least one file.",
            "Executable leaves must cover every supplied fragment exactly once.",
            "Internal fragment_ids must equal the union of descendant leaf fragment_ids.",
            "Concurrent branches must be scope-disjoint; only strict ancestor/descendant nodes may share scope.",
            "Cite every spec design-decision question key on each dependent assignment via decision_dependencies.",
            "Unmapped design-decision keys fail closed; do not omit dependents."
        ],
        "fragments": fragments,
        "design_decisions": declared_design_decisions,
        "repository_paths": files,
        "semantic_modules": semantic_inventory.modules,
        "semantic_symbols": semantic_inventory.symbols,
        })
    };
    let request_id = format!("{}-proposal", config.request_id_prefix.trim());
    let response = complete_provider_planning_request(
        provider,
        config,
        request_id,
        "provider task decomposition",
        payload,
    )?;
    let provider_plan = if self_explore {
        parse_self_explore_reply(&response, "provider task decomposition")?
    } else {
        parse_provider_task_plan(&response, "provider task decomposition")?
    };
    let mut validated = validated_provider_proposal(
        fragments,
        provider_plan,
        &allowed_fragment_ids,
        NewFileScope {
            repo,
            nested_repository_boundaries: &nested_repository_boundaries,
        },
        &files,
        &semantic_inventory,
        &[],
        config,
        "provider task decomposition",
    )?;
    record_nested_repository_boundaries(
        &mut validated.proposal.diagnostics,
        &nested_repository_boundaries,
    );
    append_provider_diagnostics(
        &mut validated.proposal.diagnostics,
        &response,
        "initial proposal",
    );

    Ok(TaskPlanningSession {
        proposal: validated.proposal,
        source: TaskPlanningSource::Provider,
        provider_id: Some(response.provider_id),
        model: Some(response.model),
        provider_usage: response.usage,
        replans_used: 0,
        completed_fragment_ids: BTreeSet::new(),
        completed_assignments: Vec::new(),
        provider_assignment_tree: validated.roots,
        assignment_dependencies: validated.assignment_dependencies,
        dependency_waves: validated.dependency_waves,
        refinement_requested_ids: validated.refinement_requested_ids,
    })
}

const SELF_EXPLORE_MAX_TOP_LEVEL_ENTRIES: usize = 64;
const SELF_EXPLORE_MAX_ENTRY_NAME_BYTES: usize = 128;

/// The bounded request for a provider that reads the repository itself. Its size
/// depends on the goal, never on the number of repository paths.
fn self_explore_payload(
    config: &ProviderPlanningConfig,
    fragments: &[TaskSpecFragment],
    design_decisions: &[DeclaredDesignDecision],
    files: &[PathBuf],
) -> serde_json::Value {
    let mut top_level = BTreeMap::<String, usize>::new();
    for file in files {
        let mut components = file.components();
        let Some(name) = components
            .next()
            .and_then(|component| component.as_os_str().to_str())
            .filter(|name| name.len() <= SELF_EXPLORE_MAX_ENTRY_NAME_BYTES)
        else {
            continue;
        };
        let name = if components.next().is_some() {
            format!("{name}/")
        } else {
            name.to_string()
        };
        let count = top_level.entry(name).or_default();
        *count = count.saturating_add(1);
    }
    let mut largest = top_level.into_iter().collect::<Vec<_>>();
    largest.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    let omitted = largest
        .len()
        .saturating_sub(SELF_EXPLORE_MAX_TOP_LEVEL_ENTRIES);
    largest.truncate(SELF_EXPLORE_MAX_TOP_LEVEL_ENTRIES);
    let child_schema = if config.max_depth > 1 {
        serde_json::json!(["recursive assignment objects with this same schema"])
    } else {
        serde_json::json!([])
    };
    let mut requirements = vec![
        "Read the repository in the working directory to find the files each fragment really needs. Do not edit anything.",
        "Reply with only the JSON object: no prose and no code fence.",
        "Reply in response_schema, or in needs_owner_response_schema when the goal has materially different interpretations or needs a choice that only the owner can make. Never guess such a choice and never combine the two forms.",
        "Read the repository before you ask. Do not ask about anything that the repository, the goal or a reasonable default answers.",
        "needs_owner has exactly one single-line question of at most 512 bytes, an optional single-line reason of at most 512 bytes, and at most 5 different options of at most 256 bytes each.",
        "Use only supplied fragment ids. Leave semantic_symbols and semantic_modules empty.",
        "assigned_paths lists existing files to edit (and may be empty for greenfield work covered solely by new_files). new_files lists files to create; each must not exist yet and its parent directory must exist.",
        "Every assignment must own at least one file (via assigned_paths or new_files). List exact files, never directories or patterns, and no file that needs no change.",
        "When a fragment asks for a test, include the test file in assigned_paths or new_files of the same assignment.",
        "Executable leaves must cover every supplied fragment exactly once.",
        "Concurrent branches must not share any file; only strict ancestor/descendant nodes may share scope. Prefer one assignment unless the work is independent.",
        "Cite every spec design-decision question key on each dependent assignment via decision_dependencies.",
    ];
    if config.max_depth > 1 {
        requirements.push(
            "Internal planning nodes may delegate to recursive child_assignments up to max_depth; internal fragment_ids must equal the union of descendant leaf fragment_ids. Set needs_refinement: true on a coarse node below max_depth only if you want a focused follow-up refinement turn to split its subtree.",
        );
    }
    requirements.push(
        "Use depends_on to declare acyclic prerequisite assignment IDs between sibling stages (for example schema -> implementation -> tests). Cycles, self-dependencies, and unknown IDs fail closed.",
    );
    serde_json::json!({
        "operation": "propose",
        "response_schema": {
            "assignments": [{
                "id": "non-empty unique string",
                "task": "bounded implementation task",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": ["existing/repository/relative/file"],
                "new_files": ["repository/relative/file/to/create"],
                "semantic_symbols": [],
                "semantic_modules": [],
                "decision_dependencies": ["question.key"],
                "depends_on": ["optional-prerequisite-assignment-id"],
                "needs_refinement": false,
                "child_assignments": child_schema
            }]
        },
        "needs_owner_response_schema": {
            "needs_owner": {
                "question": "one concrete question for the owner",
                "reason": "the ambiguity or the missing owner choice",
                "options": ["a possible answer", "another possible answer"]
            }
        },
        "bounds": {
            "max_child_assignments": config.max_child_assignments,
            "max_depth": config.max_depth,
            "depth_semantics": "root assignments are depth 1; direct children are depth 2"
        },
        "requirements": requirements,
        "fragments": fragments,
        "design_decisions": design_decisions,
        "repository_summary": {
            "file_count": files.len(),
            "top_level_file_counts": largest
                .into_iter()
                .map(|(name, count)| serde_json::json!({"entry": name, "files": count}))
                .collect::<Vec<_>>(),
            "top_level_entries_omitted": omitted,
        },
    })
}

pub fn replan_task_decomposition_with_provider<P: LlmProvider + ?Sized>(
    repo: &Path,
    session: &mut TaskPlanningSession,
    feedback: &TaskExecutionFeedback,
    provider: &mut P,
    config: &ProviderPlanningConfig,
) -> Result<()> {
    validate_provider_planning_config(config)?;
    if session.replans_used >= MAX_PROVIDER_REPLANS {
        anyhow::bail!(
            "provider re-planning limit of {MAX_PROVIDER_REPLANS} attempt(s) has been exhausted"
        );
    }
    let normalized_feedback =
        normalize_execution_feedback(feedback, &session.proposal, &session.completed_fragment_ids)?;
    let newly_completed_assignments = session
        .proposal
        .assignments
        .iter()
        .filter(|assignment| {
            normalized_feedback
                .completed_assignment_ids
                .contains(&assignment.id)
        })
        .cloned()
        .collect::<Vec<_>>();
    let newly_completed_fragment_ids = newly_completed_assignments
        .iter()
        .flat_map(|assignment| assignment.fragment_ids.iter().cloned())
        .collect::<BTreeSet<_>>();
    if let Some(overlap) = newly_completed_fragment_ids
        .intersection(&normalized_feedback.coverage_gap_fragment_ids)
        .next()
    {
        anyhow::bail!(
            "execution feedback marks newly completed fragment '{overlap}' as a coverage gap"
        );
    }
    let mut next_completed_fragment_ids = session.completed_fragment_ids.clone();
    next_completed_fragment_ids.extend(newly_completed_fragment_ids);
    let mut next_completed_assignments = session.completed_assignments.clone();
    next_completed_assignments.extend(newly_completed_assignments);
    let allowed_fragment_ids = session
        .proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .filter(|fragment_id| !next_completed_fragment_ids.contains(fragment_id))
        .collect::<BTreeSet<_>>();
    if allowed_fragment_ids.is_empty() {
        anyhow::bail!("provider re-planning has no remaining incomplete fragments");
    }

    let RepositoryFileInventory {
        files,
        nested_repository_boundaries,
    } = collect_repo_file_inventory(repo)
        .context("repository inventory failed while preparing provider task re-planning")?;
    let semantic_inventory = collect_provider_semantic_inventory(repo, &files);
    let next_attempt = session.replans_used.saturating_add(1);
    let request_id = format!(
        "{}-replan-{next_attempt:02}",
        config.request_id_prefix.trim()
    );
    let declared_design_decisions = declared_design_decisions_from_fragments(
        &session.proposal.fragments,
        Some(&allowed_fragment_ids),
    )?;
    let payload = serde_json::json!({
        "operation": "replan",
        "attempt": next_attempt,
        "max_attempts": MAX_PROVIDER_REPLANS,
        "bounds": {
            "max_child_assignments": config.max_child_assignments,
            "max_depth": config.max_depth,
            "depth_semantics": "root assignments are depth 1; direct children are depth 2"
        },
        "requirements": [
            "Revise only incomplete fragments using the execution feedback.",
            "Return only a recursive provider task-plan JSON object in WorkProposal.summary.",
            "Every assignment must own at least one supplied repository file.",
            "Executable leaves must cover every remaining fragment exactly once.",
            "Do not reclaim path, module, or symbol scope from completed assignments.",
            "Concurrent branches must be scope-disjoint; only strict ancestor/descendant nodes may share scope.",
            "Cite every remaining spec design-decision question key on each dependent assignment via decision_dependencies.",
            "Unmapped design-decision keys fail closed; do not omit dependents."
        ],
        "fragments": session.proposal.fragments,
        "remaining_fragment_ids": allowed_fragment_ids,
        "completed_fragment_ids": next_completed_fragment_ids,
        "completed_assignments": next_completed_assignments,
        "current_proposal": session.proposal,
        "current_provider_assignment_tree": session.provider_assignment_tree,
        "execution_feedback": normalized_feedback,
        "design_decisions": declared_design_decisions,
        "repository_paths": files,
        "semantic_modules": semantic_inventory.modules,
        "semantic_symbols": semantic_inventory.symbols,
    });

    session.replans_used = next_attempt;
    let response = complete_provider_planning_request(
        provider,
        config,
        request_id,
        "provider task re-planning",
        payload,
    )?;
    let provider_plan = parse_provider_task_plan(&response, "provider task re-planning")?;
    let mut validated = validated_provider_proposal(
        session.proposal.fragments.clone(),
        provider_plan,
        &allowed_fragment_ids,
        NewFileScope {
            repo,
            nested_repository_boundaries: &nested_repository_boundaries,
        },
        &files,
        &semantic_inventory,
        &next_completed_assignments,
        config,
        "provider task re-planning",
    )?;
    record_nested_repository_boundaries(
        &mut validated.proposal.diagnostics,
        &nested_repository_boundaries,
    );
    append_provider_diagnostics(
        &mut validated.proposal.diagnostics,
        &response,
        &format!("re-plan attempt {next_attempt}"),
    );
    session.source = TaskPlanningSource::Provider;
    session.provider_id = Some(response.provider_id);
    session.model = Some(response.model);
    session.provider_usage = session.provider_usage.saturating_add(response.usage);
    session.proposal = validated.proposal;
    session.provider_assignment_tree = validated.roots;
    session.assignment_dependencies = validated.assignment_dependencies;
    session.dependency_waves = validated.dependency_waves;
    session.refinement_requested_ids = validated.refinement_requested_ids;
    session.completed_fragment_ids = next_completed_fragment_ids;
    session.completed_assignments = next_completed_assignments;
    Ok(())
}

/// Ask `provider` for one focused read-only refinement of `target_assignment_id`
/// within its parent scope, depth, and assignment budget, merge the returned
/// `child_assignments` into the session tree, and re-validate the entire merged
/// tree (path containment, disjointness, new_files, depth, and DAG acyclicity).
pub fn refine_provider_subtree_with_provider<P: LlmProvider + ?Sized>(
    repo: &Path,
    session: &mut TaskPlanningSession,
    target_assignment_id: &str,
    round: usize,
    provider: &mut P,
    config: &ProviderPlanningConfig,
) -> Result<()> {
    validate_provider_planning_config(config)?;
    if session.source != TaskPlanningSource::Provider || session.provider_assignment_tree.is_empty()
    {
        anyhow::bail!("provider subtree refinement requires a provider planning session");
    }
    let (target_depth, target_node) =
        find_provider_tree_node(&session.provider_assignment_tree, target_assignment_id, 1)
            .with_context(|| {
                format!("provider subtree refinement target '{target_assignment_id}' not found")
            })?;
    if target_depth >= config.max_depth {
        anyhow::bail!(
            "provider subtree refinement target '{target_assignment_id}' is at depth {target_depth} and cannot expand within max_depth {}",
            config.max_depth
        );
    }
    let total_nodes = count_provider_tree_nodes(&session.provider_assignment_tree);
    let existing_descendants = count_provider_tree_nodes(&target_node.child_assignments);
    let remaining_child_slots = config
        .max_child_assignments
        .saturating_sub(total_nodes.saturating_sub(existing_descendants));
    if remaining_child_slots == 0 {
        anyhow::bail!(
            "provider subtree refinement for '{target_assignment_id}' has no remaining assignment budget"
        );
    }
    let RepositoryFileInventory {
        files,
        nested_repository_boundaries,
    } = collect_repo_file_inventory(repo)
        .context("repository inventory failed while preparing provider subtree refinement")?;
    let self_explore = config.inventory_mode == ProviderInventoryMode::SelfExplore;
    let semantic_inventory = if self_explore {
        ProviderSemanticInventory::default()
    } else {
        collect_provider_semantic_inventory(repo, &files)
    };
    let target_fragment_set = target_node
        .fragment_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let target_fragments = session
        .proposal
        .fragments
        .iter()
        .filter(|fragment| target_fragment_set.contains(&fragment.id))
        .cloned()
        .collect::<Vec<_>>();
    let declared_design_decisions = declared_design_decisions_from_fragments(
        &session.proposal.fragments,
        Some(&target_fragment_set),
    )?;
    let remaining_depth = config.max_depth.saturating_sub(target_depth);
    let child_schema = if remaining_depth > 1 {
        serde_json::json!(["recursive assignment objects with this same schema"])
    } else {
        serde_json::json!([])
    };
    let target_depends_on = session
        .assignment_dependencies
        .get(target_assignment_id)
        .cloned()
        .unwrap_or_default();
    let payload = serde_json::json!({
        "operation": "refine_subtree",
        "round": round,
        "target_assignment_id": target_assignment_id,
        "parent_scope": {
            "id": target_node.id,
            "task": target_node.task,
            "fragment_ids": target_node.fragment_ids,
            "assigned_paths": target_node.assigned_paths,
            "new_files": target_node.new_files,
            "depends_on": target_depends_on,
        },
        "bounds": {
            "remaining_depth": remaining_depth,
            "remaining_child_assignments": remaining_child_slots,
            "max_child_assignments": config.max_child_assignments,
            "max_depth": config.max_depth,
        },
        "response_schema": {
            "assignments": [{
                "id": "non-empty unique string",
                "task": "bounded implementation task",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": ["existing/repository/relative/file"],
                "new_files": ["repository/relative/file/to/create"],
                "semantic_symbols": [],
                "semantic_modules": [],
                "decision_dependencies": ["question.key"],
                "depends_on": ["optional-prerequisite-assignment-id"],
                "needs_refinement": false,
                "child_assignments": child_schema,
            }]
        },
        "requirements": [
            "Read the repository in the working directory without editing anything and refine ONLY target_assignment_id into disjoint child_assignments.",
            "Reply with only the JSON object: no prose and no code fence.",
            "Every child assigned_paths and new_files entry must stay strictly within parent_scope.",
            "Executable descendant leaves must cover parent_scope.fragment_ids exactly once.",
            "Sibling branches must be scope-disjoint; use depends_on for acyclic stage ordering without cycles or unknown IDs.",
            "Set needs_refinement: true only if a refined child still requires another bounded pass within remaining_depth."
        ],
        "fragments": target_fragments,
        "design_decisions": declared_design_decisions,
    });
    let request_id = format!(
        "{}-refine-{round:02}-{target_assignment_id}",
        config.request_id_prefix.trim()
    );
    let response = complete_provider_planning_request(
        provider,
        config,
        request_id,
        "provider subtree refinement",
        payload,
    )?;
    let refined_children = if self_explore {
        parse_self_explore_reply(&response, "provider subtree refinement")?
    } else {
        parse_provider_task_plan(&response, "provider subtree refinement")?
    };
    if refined_children.assignments.is_empty() {
        anyhow::bail!(
            "provider subtree refinement for '{target_assignment_id}' returned no child assignments"
        );
    }

    let mut raw_roots = session
        .provider_assignment_tree
        .iter()
        .map(|node| {
            raw_tree_from_validated(
                node,
                &session.assignment_dependencies,
                &session.refinement_requested_ids,
            )
        })
        .collect::<Vec<_>>();
    let replaced = replace_raw_tree_children(
        &mut raw_roots,
        target_assignment_id,
        refined_children.assignments,
    );
    if !replaced {
        anyhow::bail!(
            "provider subtree refinement target '{target_assignment_id}' disappeared during merge"
        );
    }
    let allowed_fragment_ids = session
        .proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .filter(|fragment_id| !session.completed_fragment_ids.contains(fragment_id))
        .collect::<BTreeSet<_>>();
    let mut validated = validated_provider_proposal(
        session.proposal.fragments.clone(),
        RawProviderRecursiveTaskPlan {
            assignments: raw_roots,
        },
        &allowed_fragment_ids,
        NewFileScope {
            repo,
            nested_repository_boundaries: &nested_repository_boundaries,
        },
        &files,
        &semantic_inventory,
        &session.completed_assignments,
        config,
        "provider subtree refinement",
    )?;
    record_nested_repository_boundaries(
        &mut validated.proposal.diagnostics,
        &nested_repository_boundaries,
    );
    append_provider_diagnostics(
        &mut validated.proposal.diagnostics,
        &response,
        &format!("subtree refinement round {round} ({target_assignment_id})"),
    );
    session.provider_id = Some(response.provider_id);
    session.model = Some(response.model);
    session.provider_usage = session.provider_usage.saturating_add(response.usage);
    session.proposal = validated.proposal;
    session.provider_assignment_tree = validated.roots;
    session.assignment_dependencies = validated.assignment_dependencies;
    session.dependency_waves = validated.dependency_waves;
    session.refinement_requested_ids = validated.refinement_requested_ids;
    Ok(())
}

fn find_provider_tree_node<'a>(
    nodes: &'a [ProviderTaskAssignmentTree],
    target_id: &str,
    depth: usize,
) -> Option<(usize, &'a ProviderTaskAssignmentTree)> {
    for node in nodes {
        if node.id == target_id {
            return Some((depth, node));
        }
        if let Some(found) = find_provider_tree_node(&node.child_assignments, target_id, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn count_provider_tree_nodes(nodes: &[ProviderTaskAssignmentTree]) -> usize {
    nodes
        .iter()
        .map(|node| 1usize.saturating_add(count_provider_tree_nodes(&node.child_assignments)))
        .sum()
}

fn raw_tree_from_validated(
    node: &ProviderTaskAssignmentTree,
    dependencies: &BTreeMap<String, Vec<String>>,
    refinement_requested: &BTreeSet<String>,
) -> RawProviderTaskAssignmentTree {
    RawProviderTaskAssignmentTree {
        id: node.id.clone(),
        task: node.task.clone(),
        fragment_ids: node.fragment_ids.clone(),
        assigned_paths: node.assigned_paths.clone(),
        semantic_symbols: node.semantic_symbols.clone(),
        semantic_modules: node.semantic_modules.clone(),
        decision_dependencies: node.decision_dependencies.clone(),
        depends_on: dependencies.get(&node.id).cloned().unwrap_or_default(),
        needs_refinement: refinement_requested.contains(&node.id),
        new_files: node.new_files.clone(),
        child_assignments: node
            .child_assignments
            .iter()
            .map(|child| raw_tree_from_validated(child, dependencies, refinement_requested))
            .collect(),
    }
}

fn replace_raw_tree_children(
    nodes: &mut [RawProviderTaskAssignmentTree],
    target_id: &str,
    new_children: Vec<RawProviderTaskAssignmentTree>,
) -> bool {
    for node in nodes {
        if node.id == target_id {
            node.needs_refinement = false;
            node.child_assignments = new_children;
            return true;
        }
        if replace_raw_tree_children(&mut node.child_assignments, target_id, new_children.clone()) {
            return true;
        }
    }
    false
}

/// Revises remaining heuristic work from execution feedback without invoking a planner model.
///
/// Completed assignments stay frozen. Remaining fragments are rematched through the
/// existing deterministic decomposer, optionally steered by feedback notes, then
/// checked against the same disjointness and completed-scope gates as provider replans.
/// This is the first #80 slice: a bounded feedback hook, not model-driven recursive planning.
pub fn replan_task_decomposition_from_feedback(
    repo: &Path,
    session: &mut TaskPlanningSession,
    feedback: &TaskExecutionFeedback,
) -> Result<()> {
    if session.source != TaskPlanningSource::Heuristic {
        anyhow::bail!(
            "feedback re-planning without a provider requires a heuristic planning session"
        );
    }
    if !session.provider_assignment_tree.is_empty() {
        anyhow::bail!("heuristic planning session unexpectedly carries a provider assignment tree");
    }
    if session.replans_used >= MAX_PROVIDER_REPLANS {
        anyhow::bail!("re-planning limit of {MAX_PROVIDER_REPLANS} attempt(s) has been exhausted");
    }

    let normalized_feedback =
        normalize_execution_feedback(feedback, &session.proposal, &session.completed_fragment_ids)?;
    let newly_completed_assignments = session
        .proposal
        .assignments
        .iter()
        .filter(|assignment| {
            normalized_feedback
                .completed_assignment_ids
                .contains(&assignment.id)
        })
        .cloned()
        .collect::<Vec<_>>();
    let newly_completed_fragment_ids = newly_completed_assignments
        .iter()
        .flat_map(|assignment| assignment.fragment_ids.iter().cloned())
        .collect::<BTreeSet<_>>();
    if let Some(overlap) = newly_completed_fragment_ids
        .intersection(&normalized_feedback.coverage_gap_fragment_ids)
        .next()
    {
        anyhow::bail!(
            "execution feedback marks newly completed fragment '{overlap}' as a coverage gap"
        );
    }

    let mut next_completed_fragment_ids = session.completed_fragment_ids.clone();
    next_completed_fragment_ids.extend(newly_completed_fragment_ids);
    let mut next_completed_assignments = session.completed_assignments.clone();
    next_completed_assignments.extend(newly_completed_assignments);

    let remaining_fragments = session
        .proposal
        .fragments
        .iter()
        .filter(|fragment| !next_completed_fragment_ids.contains(&fragment.id))
        .cloned()
        .collect::<Vec<_>>();
    if remaining_fragments.is_empty() {
        anyhow::bail!("feedback re-planning has no remaining incomplete fragments");
    }

    let rematch_body = remaining_fragments
        .iter()
        .map(|fragment| format!("- {}", fragment.text))
        .chain(
            normalized_feedback
                .notes
                .iter()
                .map(|note| format!("- {note}")),
        )
        .collect::<Vec<_>>()
        .join("\n");
    let rematch_fragments = remaining_fragments
        .iter()
        .map(|fragment| {
            let apply_notes = normalized_feedback
                .coverage_gap_fragment_ids
                .contains(&fragment.id)
                || session.proposal.assignments.iter().any(|assignment| {
                    normalized_feedback
                        .failed_assignment_ids
                        .contains(&assignment.id)
                        && assignment.fragment_ids.contains(&fragment.id)
                })
                || (normalized_feedback.failed_assignment_ids.is_empty()
                    && normalized_feedback.coverage_gap_fragment_ids.is_empty());
            let text = if apply_notes && !normalized_feedback.notes.is_empty() {
                let mut text = fragment.text.clone();
                for note in &normalized_feedback.notes {
                    text.push(' ');
                    text.push_str(note);
                }
                text
            } else {
                fragment.text.clone()
            };
            TaskSpecFragment {
                id: fragment.id.clone(),
                text,
            }
        })
        .collect::<Vec<_>>();

    let next_attempt = session.replans_used.saturating_add(1);
    let mut proposal =
        propose_task_decomposition_from_fragments(repo, rematch_fragments, "", &rematch_body)?;
    if proposal.assignments.is_empty() {
        anyhow::bail!("feedback re-planning produced no remaining executable assignments");
    }
    for (index, assignment) in proposal.assignments.iter_mut().enumerate() {
        assignment.id = format!("assignment-replan-{next_attempt:02}-{:03}", index + 1);
        assignment.task = assignment
            .fragment_ids
            .iter()
            .filter_map(|fragment_id| {
                remaining_fragments
                    .iter()
                    .find(|fragment| &fragment.id == fragment_id)
                    .map(|fragment| fragment.text.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    let scoped_nodes = proposal
        .assignments
        .iter()
        .enumerate()
        .map(|(index, assignment)| (vec![index], assignment.clone()))
        .collect::<Vec<_>>();
    validate_completed_scope_not_reclaimed(
        &scoped_nodes,
        &next_completed_assignments,
        "feedback re-planning",
    )?;
    validate_task_assignment_disjointness(&proposal.assignments)
        .context("feedback re-planning remaining assignments are not independently assignable")?;
    proposal.fragments = session.proposal.fragments.clone();
    proposal.diagnostics.notes.push(format!(
        "heuristic re-plan attempt {next_attempt} used execution feedback without a planner model"
    ));

    session.replans_used = next_attempt;
    session.proposal = proposal;
    session.completed_fragment_ids = next_completed_fragment_ids;
    session.completed_assignments = next_completed_assignments;
    Ok(())
}

fn validate_provider_planning_config(config: &ProviderPlanningConfig) -> Result<()> {
    if config.request_id_prefix.trim().is_empty() {
        anyhow::bail!("provider planning request_id_prefix cannot be empty");
    }
    if config.model.trim().is_empty() {
        anyhow::bail!("provider planning model cannot be empty");
    }
    if config.max_child_assignments == 0
        || config.max_child_assignments > TASK_PROPOSAL_MAX_ASSIGNMENTS
    {
        anyhow::bail!(
            "provider planning max_child_assignments must be between 1 and {TASK_PROPOSAL_MAX_ASSIGNMENTS}"
        );
    }
    if config.max_depth == 0 || config.max_depth > REPOSITORY_INVENTORY_MAX_DEPTH {
        anyhow::bail!(
            "provider planning max_depth must be between 1 and {REPOSITORY_INVENTORY_MAX_DEPTH}"
        );
    }
    Ok(())
}

fn complete_provider_planning_request<P: LlmProvider + ?Sized>(
    provider: &mut P,
    config: &ProviderPlanningConfig,
    request_id: String,
    operation: &str,
    payload: serde_json::Value,
) -> Result<LlmResponse> {
    let task = format!(
        "{operation}. Deterministic MARS validation is authoritative; do not propose commands or patches.\n{}",
        serde_json::to_string(&payload).context("failed to serialize provider planning input")?
    );
    let budget = RequestBudget::default();
    let mut context = PromptContext::new(task, "supervisor-planner");
    context.budget = budget;
    context.provider_capabilities = provider.capabilities();
    let prompt = context.assemble_prompt(&Redactor::new());
    if prompt.render().len() > budget.max_input_chars {
        anyhow::bail!(
            "{operation} prompt exceeds its {} character provider boundary",
            budget.max_input_chars
        );
    }
    let mut request =
        LlmRequest::new(request_id.clone(), config.model.trim(), prompt).with_budget(budget);
    request
        .metadata
        .insert("planning_operation".to_string(), operation.to_string());
    let response = provider.complete(request).map_err(|error| {
        crate::budget_ledger::record_bound_provider_error_preserving_source(error).context(format!(
            "provider '{}' failed during {operation}",
            provider.provider_id()
        ))
    })?;
    if response.request_id != request_id {
        anyhow::bail!(
            "{operation} response request id '{}' does not match '{}'",
            response.request_id,
            request_id
        );
    }
    if !response.proposal.commands.is_empty() || !response.proposal.patches.is_empty() {
        anyhow::bail!("{operation} response must not contain commands or patches");
    }
    Ok(response)
}

/// Read a self-exploring provider's reply. A question for the owner becomes a
/// typed [`ProviderNeedsOwner`] error, so no caller can mistake it for a plan.
fn parse_self_explore_reply(
    response: &LlmResponse,
    operation: &str,
) -> Result<RawProviderRecursiveTaskPlan> {
    let summary = &response.proposal.summary;
    let mentions_owner = serde_json::from_str::<serde_json::Value>(summary)
        .is_ok_and(|reply| reply.get("needs_owner").is_some());
    if !mentions_owner {
        return parse_provider_task_plan(response, operation);
    }
    let reply: SelfExploreReply = serde_json::from_str(summary)
        .with_context(|| format!("{operation} response has a malformed needs_owner reply"))?;
    let Some(question) = reply.needs_owner else {
        return Ok(RawProviderRecursiveTaskPlan {
            assignments: reply.assignments,
        });
    };
    if !reply.assignments.is_empty() {
        bail!("{operation} response combines needs_owner with assignments");
    }
    let question = question
        .validated()
        .with_context(|| format!("{operation} response has a malformed needs_owner reply"))?;
    Err(ProviderNeedsOwner(question).into())
}

fn parse_provider_task_plan(
    response: &LlmResponse,
    operation: &str,
) -> Result<RawProviderRecursiveTaskPlan> {
    let summary = &response.proposal.summary;
    if let Ok(recursive) = serde_json::from_str::<RawProviderRecursiveTaskPlan>(summary) {
        return Ok(recursive);
    }
    let flat: ProviderTaskPlan = serde_json::from_str(summary).with_context(|| {
        format!("{operation} response summary is not a recursive provider task-plan JSON object")
    })?;
    // The flat form ignores unknown assignment fields and has no recursive fields.
    if summary.contains("\"new_files\"")
        || summary.contains("\"depends_on\"")
        || summary.contains("\"needs_refinement\"")
    {
        anyhow::bail!(
            "{operation} response declares new_files, depends_on, or needs_refinement outside the recursive schema"
        );
    }
    Ok(flat.into())
}

#[derive(Debug, Clone, Default)]
struct ProviderSemanticInventory {
    modules: BTreeSet<String>,
    symbols: BTreeSet<String>,
}

fn collect_provider_semantic_inventory(
    repo: &Path,
    allowed_files: &[PathBuf],
) -> ProviderSemanticInventory {
    let allowed = allowed_files.iter().cloned().collect::<BTreeSet<_>>();
    let Ok(map) = repo_semantic::scan_repository_with_exclusions(repo, Some(&allowed), &[]) else {
        return ProviderSemanticInventory::default();
    };
    let allowed_files = allowed_files.iter().collect::<BTreeSet<_>>();
    let modules = map
        .files
        .iter()
        .filter(|file| allowed_files.contains(&file.path))
        .map(|file| file.module_path.join("::"))
        .chain(
            map.symbols
                .iter()
                .filter(|symbol| {
                    allowed_files.contains(&symbol.file)
                        && symbol.kind == repo_semantic::SemanticSymbolKind::Module
                })
                .map(|symbol| symbol.qualified_path.join("::")),
        )
        .filter(|module| !module.is_empty())
        .collect();
    let symbols = map
        .symbols
        .iter()
        .filter(|symbol| allowed_files.contains(&symbol.file))
        .map(|symbol| symbol.qualified_path.join("::"))
        .filter(|symbol| !symbol.is_empty())
        .collect();
    ProviderSemanticInventory { modules, symbols }
}

struct ProviderTreeValidationState {
    ids: BTreeSet<String>,
    parent_by_id: BTreeMap<String, Option<String>>,
    depends_on: BTreeMap<String, Vec<String>>,
    refinement_requested_ids: BTreeSet<String>,
    leaf_fragment_ids: BTreeSet<String>,
    leaf_assignments: Vec<TaskAssignmentProposal>,
    /// New files by portable key, so two spellings cannot name one file.
    new_files: BTreeMap<String, PathBuf>,
    scoped_nodes: Vec<(Vec<usize>, TaskAssignmentProposal)>,
    total_nodes: usize,
    total_scope_items: usize,
    total_task_bytes: usize,
}

impl ProviderTreeValidationState {
    fn new() -> Self {
        Self {
            ids: BTreeSet::new(),
            parent_by_id: BTreeMap::new(),
            depends_on: BTreeMap::new(),
            refinement_requested_ids: BTreeSet::new(),
            leaf_fragment_ids: BTreeSet::new(),
            leaf_assignments: Vec::new(),
            new_files: BTreeMap::new(),
            scoped_nodes: Vec::new(),
            total_nodes: 0,
            total_scope_items: 0,
            total_task_bytes: 0,
        }
    }
}

struct ValidatedProviderProposalOutput {
    proposal: TaskDecompositionProposal,
    roots: Vec<ProviderTaskAssignmentTree>,
    assignment_dependencies: BTreeMap<String, Vec<String>>,
    dependency_waves: Vec<Vec<String>>,
    refinement_requested_ids: BTreeSet<String>,
}

/// Whether a provider's new-file path has no control or glob character, no
/// component with surrounding whitespace, and no hidden dot-prefixed component.
fn is_plain_new_file_name(target: &str) -> bool {
    !target
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '*' | '?' | '[' | ']'))
        && target
            .split('/')
            .all(|component| component.trim() == component && !component.starts_with('.'))
}

/// A comparison key that is equal for paths that differ only in letter case or
/// in Unicode composition (NFC or NFD), which some filesystems treat as one.
///
/// Each run that contains non-ASCII text is lowercased, and `ß` and the final
/// `ς` are folded to `ss` and `σ`, because the UTS #46 mapping of the `url` crate
/// keeps both although case-insensitive filesystems fold them. That mapping then
/// folds the remaining case and normalizes to NFC. It also merges compatibility
/// forms, so it can only find more collisions. `None` means that the mapping
/// refuses the name.
fn portable_path_key(path: &Path) -> Option<String> {
    /// Keeps a numeric run from being read as an IPv4 address.
    const SUFFIX: &str = ".x";
    let mut key = String::new();
    let mut rest = path.to_str()?;
    while let Some(first) = rest.chars().next() {
        let in_run = |ch: char| ch.is_ascii_alphanumeric() || !ch.is_ascii();
        if !in_run(first) {
            key.push(first);
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let (run, after) = rest.split_at(rest.find(|ch| !in_run(ch)).unwrap_or(rest.len()));
        if run.is_ascii() {
            key.push_str(&run.to_ascii_lowercase());
        } else {
            let folded = run.to_lowercase().replace('ß', "ss").replace('ς', "σ");
            let url::Host::Domain(mapped) = url::Host::parse(&format!("{folded}{SUFFIX}")).ok()?
            else {
                return None;
            };
            key.push_str(mapped.strip_suffix(SUFFIX)?);
        }
        rest = after;
    }
    Some(key)
}

/// Repository evidence for validating files a provider wants to create.
#[derive(Clone, Copy)]
struct NewFileScope<'a> {
    repo: &'a Path,
    nested_repository_boundaries: &'a [PathBuf],
}

#[allow(clippy::too_many_arguments)]
fn validated_provider_proposal(
    fragments: Vec<TaskSpecFragment>,
    provider_plan: RawProviderRecursiveTaskPlan,
    allowed_fragment_ids: &BTreeSet<String>,
    new_file_scope: NewFileScope<'_>,
    files: &[PathBuf],
    semantic_inventory: &ProviderSemanticInventory,
    completed_assignments: &[TaskAssignmentProposal],
    config: &ProviderPlanningConfig,
    operation: &str,
) -> Result<ValidatedProviderProposalOutput> {
    if provider_plan.assignments.is_empty() {
        anyhow::bail!("{operation} returned no actionable assignments");
    }
    if provider_plan.assignments.len() > config.max_child_assignments {
        anyhow::bail!(
            "{operation} returned {} root assignments but at most {} are allowed",
            provider_plan.assignments.len(),
            config.max_child_assignments
        );
    }
    let file_set = files.iter().cloned().collect::<BTreeSet<_>>();
    let mut state = ProviderTreeValidationState::new();
    let mut normalized_roots = Vec::with_capacity(provider_plan.assignments.len());
    for (root_index, root) in provider_plan.assignments.into_iter().enumerate() {
        let (normalized, _, _) = normalize_provider_assignment_tree(
            root,
            None,
            1,
            vec![root_index],
            allowed_fragment_ids,
            new_file_scope,
            &file_set,
            semantic_inventory,
            config,
            operation,
            &mut state,
        )?;
        normalized_roots.push(normalized);
    }
    if state.leaf_fragment_ids != *allowed_fragment_ids {
        let missing = allowed_fragment_ids
            .difference(&state.leaf_fragment_ids)
            .cloned()
            .collect::<Vec<_>>();
        anyhow::bail!(
            "{operation} executable leaves do not cover every incomplete fragment; missing {missing:?}"
        );
    }
    validate_concurrent_tree_disjointness(&state.scoped_nodes, operation)?;
    validate_completed_scope_not_reclaimed(&state.scoped_nodes, completed_assignments, operation)?;
    validate_provider_decision_mapping(
        &fragments,
        allowed_fragment_ids,
        &normalized_roots,
        operation,
    )?;
    let dependency_waves = validate_and_order_provider_dependency_waves(
        &mut normalized_roots,
        &state.depends_on,
        &state.parent_by_id,
        operation,
    )?;
    // Reorder executable leaves to match the DAG-ordered DFS preorder of the tree.
    let mut leaves_by_id = state
        .leaf_assignments
        .into_iter()
        .map(|leaf| (leaf.id.clone(), leaf))
        .collect::<BTreeMap<_, _>>();
    let mut ordered_leaves = Vec::with_capacity(leaves_by_id.len());
    collect_ordered_leaf_proposals(&normalized_roots, &mut leaves_by_id, &mut ordered_leaves);
    validate_task_assignment_disjointness(&ordered_leaves)
        .with_context(|| format!("{operation} executable leaves failed disjointness validation"))?;
    let disjointness = task_assignment_disjointness(&ordered_leaves)?;
    Ok(ValidatedProviderProposalOutput {
        proposal: TaskDecompositionProposal {
            fragments,
            assignments: ordered_leaves,
            coverage_gaps: Vec::new(),
            diagnostics: TaskPathProposalDiagnostics::default(),
            disjointness,
        },
        roots: normalized_roots,
        assignment_dependencies: state.depends_on,
        dependency_waves,
        refinement_requested_ids: state.refinement_requested_ids,
    })
}

fn collect_ordered_leaf_proposals(
    nodes: &[ProviderTaskAssignmentTree],
    leaves_by_id: &mut BTreeMap<String, TaskAssignmentProposal>,
    out: &mut Vec<TaskAssignmentProposal>,
) {
    for node in nodes {
        if node.child_assignments.is_empty() {
            if let Some(leaf) = leaves_by_id.remove(&node.id) {
                out.push(leaf);
            }
        } else {
            collect_ordered_leaf_proposals(&node.child_assignments, leaves_by_id, out);
        }
    }
}

/// Validate a directed acyclic dependency graph (`depends_on`) across a set of
/// assignment IDs with optional tree parentage, rejecting unknown IDs,
/// self-dependencies, duplicate dependencies, ancestor/descendant dependencies,
/// and cycles fail-closed. Returns wave buckets when any dependency is declared.
pub fn validate_dependency_dag(
    ordered_ids: &[String],
    parent_by_id: &BTreeMap<String, Option<String>>,
    dependencies: &BTreeMap<String, Vec<String>>,
    require_ordered_prerequisites: bool,
    operation: &str,
) -> Result<Vec<Vec<String>>> {
    let index_by_id = ordered_ids
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect::<BTreeMap<_, _>>();
    let mut normalized_deps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, deps) in dependencies {
        if !index_by_id.contains_key(id.as_str()) {
            anyhow::bail!("{operation} dependency map references unknown assignment '{id}'");
        }
        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(deps.len());
        for dep in deps {
            let dep = dep.trim();
            if dep.is_empty() {
                anyhow::bail!("{operation} assignment '{id}' has an empty depends_on entry");
            }
            if dep == id {
                anyhow::bail!("{operation} assignment '{id}' cannot depend on itself");
            }
            if !seen.insert(dep) {
                anyhow::bail!("{operation} assignment '{id}' repeats dependency '{dep}'");
            }
            if !index_by_id.contains_key(dep) {
                anyhow::bail!(
                    "{operation} assignment '{id}' depends on unknown assignment '{dep}'"
                );
            }
            if dependency_is_ancestor(parent_by_id, id, dep)
                || dependency_is_ancestor(parent_by_id, dep, id)
            {
                anyhow::bail!(
                    "{operation} assignment '{id}' cannot declare ancestor/descendant dependency '{dep}'"
                );
            }
            if require_ordered_prerequisites
                && index_by_id.get(dep).copied().unwrap_or(usize::MAX)
                    >= index_by_id.get(id.as_str()).copied().unwrap_or(0)
            {
                anyhow::bail!(
                    "{operation} assignment '{id}' depends on '{dep}' which does not precede it in wave order"
                );
            }
            entries.push(dep);
        }
        if !entries.is_empty() {
            normalized_deps.insert(id.as_str(), entries);
        }
    }
    if normalized_deps.is_empty() {
        return Ok(Vec::new());
    }

    // Kahn's topological sort over explicit dependency edges + parent-before-child
    // ordering to guarantee global acyclicity and compute deterministic wave ranks.
    let mut indegree: BTreeMap<&str, usize> =
        ordered_ids.iter().map(|id| (id.as_str(), 0usize)).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, deps) in &normalized_deps {
        for dep in deps {
            dependents.entry(*dep).or_default().push(*id);
            if let Some(degree) = indegree.get_mut(*id) {
                *degree = degree.saturating_add(1);
            }
        }
    }
    for (id, parent) in parent_by_id {
        if let Some(parent_id) = parent.as_deref() {
            if index_by_id.contains_key(id.as_str()) && index_by_id.contains_key(parent_id) {
                dependents.entry(parent_id).or_default().push(id.as_str());
                if let Some(degree) = indegree.get_mut(id.as_str()) {
                    *degree = degree.saturating_add(1);
                }
            }
        }
    }

    let mut ready = BTreeSet::new();
    for (index, id) in ordered_ids.iter().enumerate() {
        if indegree.get(id.as_str()).copied().unwrap_or(0) == 0 {
            ready.insert(index);
        }
    }
    let mut visited = 0usize;
    let mut wave_rank: BTreeMap<&str, usize> = BTreeMap::new();
    while let Some(index) = ready.pop_first() {
        let id = ordered_ids[index].as_str();
        visited = visited.saturating_add(1);
        let parent_wave = parent_by_id
            .get(id)
            .and_then(|parent| parent.as_deref())
            .and_then(|parent_id| wave_rank.get(parent_id).copied())
            .unwrap_or(0);
        let dep_wave = normalized_deps
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|dep| wave_rank.get(*dep).copied())
            .map(|rank| rank.saturating_add(1))
            .max()
            .unwrap_or(0);
        wave_rank.insert(id, parent_wave.max(dep_wave));
        if let Some(next_list) = dependents.get(id) {
            for next in next_list {
                if let Some(degree) = indegree.get_mut(*next) {
                    *degree = degree.saturating_sub(1);
                    if *degree == 0 {
                        if let Some(next_index) = index_by_id.get(*next).copied() {
                            ready.insert(next_index);
                        }
                    }
                }
            }
        }
    }
    if visited != ordered_ids.len() {
        anyhow::bail!("{operation} assignment dependency graph contains a cycle");
    }

    let max_wave = wave_rank.values().copied().max().unwrap_or(0);
    let mut waves = vec![Vec::new(); max_wave.saturating_add(1)];
    for id in ordered_ids {
        let rank = wave_rank.get(id.as_str()).copied().unwrap_or(0);
        if let Some(bucket) = waves.get_mut(rank) {
            bucket.push(id.clone());
        }
    }
    Ok(waves)
}

fn dependency_is_ancestor<'a>(
    parent_by_id: &'a BTreeMap<String, Option<String>>,
    ancestor: &str,
    mut descendant: &'a str,
) -> bool {
    let mut seen = BTreeSet::new();
    while let Some(Some(parent)) = parent_by_id.get(descendant) {
        if parent == ancestor {
            return true;
        }
        if !seen.insert(parent.as_str()) {
            break;
        }
        descendant = parent.as_str();
    }
    false
}

fn collect_tree_preorder_ids(nodes: &[ProviderTaskAssignmentTree], out: &mut Vec<String>) {
    for node in nodes {
        out.push(node.id.clone());
        collect_tree_preorder_ids(&node.child_assignments, out);
    }
}

fn collect_subtree_id_set<'a>(node: &'a ProviderTaskAssignmentTree, out: &mut BTreeSet<&'a str>) {
    out.insert(node.id.as_str());
    for child in &node.child_assignments {
        collect_subtree_id_set(child, out);
    }
}

fn topo_order_provider_siblings(
    siblings: &mut Vec<ProviderTaskAssignmentTree>,
    dependencies: &BTreeMap<String, Vec<String>>,
    operation: &str,
) -> Result<()> {
    for sibling in siblings.iter_mut() {
        if !sibling.child_assignments.is_empty() {
            topo_order_provider_siblings(&mut sibling.child_assignments, dependencies, operation)?;
        }
    }
    if siblings.len() <= 1 || dependencies.is_empty() {
        return Ok(());
    }
    let subtree_ids = siblings
        .iter()
        .map(|node| {
            let mut set = BTreeSet::new();
            collect_subtree_id_set(node, &mut set);
            set
        })
        .collect::<Vec<_>>();
    let mut owner_by_id = BTreeMap::new();
    for (sibling_index, set) in subtree_ids.iter().enumerate() {
        for id in set {
            owner_by_id.insert(*id, sibling_index);
        }
    }
    let mut indegree = vec![0usize; siblings.len()];
    let mut edges: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); siblings.len()];
    for (id, deps) in dependencies {
        let Some(&target_sibling) = owner_by_id.get(id.as_str()) else {
            continue;
        };
        for dep in deps {
            let Some(&source_sibling) = owner_by_id.get(dep.as_str()) else {
                continue;
            };
            if source_sibling != target_sibling && edges[source_sibling].insert(target_sibling) {
                indegree[target_sibling] = indegree[target_sibling].saturating_add(1);
            }
        }
    }
    let mut ready = BTreeSet::new();
    for (index, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.insert(index);
        }
    }
    let mut order = Vec::with_capacity(siblings.len());
    while let Some(index) = ready.pop_first() {
        order.push(index);
        for &next in &edges[index] {
            indegree[next] = indegree[next].saturating_sub(1);
            if indegree[next] == 0 {
                ready.insert(next);
            }
        }
    }
    if order.len() != siblings.len() {
        anyhow::bail!("{operation} assignment dependency graph contains a cycle");
    }
    let mut slots: Vec<Option<ProviderTaskAssignmentTree>> = siblings.drain(..).map(Some).collect();
    for index in order {
        if let Some(node) = slots[index].take() {
            siblings.push(node);
        }
    }
    Ok(())
}

fn validate_and_order_provider_dependency_waves(
    roots: &mut Vec<ProviderTaskAssignmentTree>,
    dependencies: &BTreeMap<String, Vec<String>>,
    parent_by_id: &BTreeMap<String, Option<String>>,
    operation: &str,
) -> Result<Vec<Vec<String>>> {
    let mut initial_ids = Vec::new();
    collect_tree_preorder_ids(roots, &mut initial_ids);
    if dependencies.is_empty() {
        return Ok(Vec::new());
    }
    // First validate IDs, non-self/non-ancestor edges, and direct acyclicity.
    validate_dependency_dag(&initial_ids, parent_by_id, dependencies, false, operation)?;
    // Topologically order every sibling list so prerequisites precede dependents.
    topo_order_provider_siblings(roots, dependencies, operation)?;
    // Verify the final DFS preorder satisfies every dependency edge and compute waves.
    let mut ordered_ids = Vec::new();
    collect_tree_preorder_ids(roots, &mut ordered_ids);
    validate_dependency_dag(&ordered_ids, parent_by_id, dependencies, true, operation)
}

#[allow(clippy::too_many_arguments)]
fn normalize_provider_assignment_tree(
    node: RawProviderTaskAssignmentTree,
    parent_id: Option<&str>,
    depth: usize,
    lineage: Vec<usize>,
    allowed_fragment_ids: &BTreeSet<String>,
    new_file_scope: NewFileScope<'_>,
    file_set: &BTreeSet<PathBuf>,
    semantic_inventory: &ProviderSemanticInventory,
    config: &ProviderPlanningConfig,
    operation: &str,
    state: &mut ProviderTreeValidationState,
) -> Result<(
    ProviderTaskAssignmentTree,
    BTreeSet<String>,
    BTreeSet<PathBuf>,
)> {
    if depth > config.max_depth {
        anyhow::bail!(
            "{operation} assignment tree reaches depth {depth} but max_depth is {} (roots are depth 1)",
            config.max_depth
        );
    }
    if node.child_assignments.len() > config.max_child_assignments {
        anyhow::bail!(
            "{operation} assignment '{}' has {} children but at most {} are allowed",
            node.id.trim(),
            node.child_assignments.len(),
            config.max_child_assignments
        );
    }
    state.total_nodes = state
        .total_nodes
        .checked_add(1)
        .context("provider planning assignment count overflowed")?;
    if state.total_nodes > config.max_child_assignments {
        anyhow::bail!(
            "{operation} contains more than {} total flattened assignments",
            config.max_child_assignments
        );
    }
    if state.total_nodes > TASK_PROPOSAL_MAX_ASSIGNMENTS {
        anyhow::bail!(
            "{operation} contains more than {TASK_PROPOSAL_MAX_ASSIGNMENTS} total assignments"
        );
    }

    let id = node.id.trim().to_string();
    if id.is_empty() {
        anyhow::bail!("{operation} assignment id cannot be empty");
    }
    if !state.ids.insert(id.clone()) {
        anyhow::bail!("{operation} repeats assignment id '{id}'");
    }
    state
        .parent_by_id
        .insert(id.clone(), parent_id.map(str::to_string));
    if !node.depends_on.is_empty() {
        let mut normalized_deps = Vec::with_capacity(node.depends_on.len());
        let mut seen_deps = BTreeSet::new();
        for dep in &node.depends_on {
            let dep = dep.trim();
            if dep.is_empty() {
                anyhow::bail!("{operation} assignment '{id}' has an empty depends_on entry");
            }
            if dep == id {
                anyhow::bail!("{operation} assignment '{id}' cannot depend on itself");
            }
            if !seen_deps.insert(dep.to_string()) {
                anyhow::bail!("{operation} assignment '{id}' repeats dependency '{dep}'");
            }
            normalized_deps.push(dep.to_string());
        }
        state.depends_on.insert(id.clone(), normalized_deps);
    }
    if node.needs_refinement {
        if depth >= config.max_depth {
            anyhow::bail!(
                "{operation} assignment '{id}' requests subtree refinement at depth {depth} but max_depth is {}",
                config.max_depth
            );
        }
        state.refinement_requested_ids.insert(id.clone());
    }
    let task = node.task.trim().to_string();
    if task.is_empty() {
        anyhow::bail!("{operation} assignment '{id}' has an empty task");
    }
    if task.len() > TASK_SPEC_MAX_FRAGMENT_BYTES {
        anyhow::bail!(
            "{operation} assignment '{id}' task contains {} bytes but at most {} are allowed",
            task.len(),
            TASK_SPEC_MAX_FRAGMENT_BYTES
        );
    }
    state.total_task_bytes = state
        .total_task_bytes
        .checked_add(task.len())
        .context("provider planning task byte count overflowed")?;
    if state.total_task_bytes > TASK_SPEC_MAX_TOTAL_BYTES {
        anyhow::bail!(
            "{operation} assignment tasks exceed their {TASK_SPEC_MAX_TOTAL_BYTES}-byte aggregate limit"
        );
    }

    let fragment_ids =
        normalize_provider_fragment_ids(node.fragment_ids, allowed_fragment_ids, &id, operation)?;
    let assigned_paths = node
        .assigned_paths
        .iter()
        .map(normalize_repo_relative_path)
        .collect::<std::result::Result<BTreeSet<_>, _>>()
        .with_context(|| format!("{operation} assignment '{id}' has an invalid path"))?;
    if assigned_paths.is_empty() && node.new_files.is_empty() {
        anyhow::bail!("{operation} assignment '{id}' must own at least one repository file");
    }
    if let Some(unknown) = assigned_paths.iter().find(|path| !file_set.contains(*path)) {
        anyhow::bail!(
            "{operation} assignment '{id}' references repository path '{}' that is not an inventoried file",
            unknown.display()
        );
    }
    let mut new_files = BTreeSet::new();
    for path in &node.new_files {
        let (key, target) = path
            .to_str()
            .filter(|target| is_plain_new_file_name(target))
            .and_then(|target| {
                safe_missing_new_file_target(
                    new_file_scope.repo,
                    target,
                    file_set,
                    new_file_scope.nested_repository_boundaries,
                )
            })
            .and_then(|target| Some((portable_path_key(&target)?, target)))
            // A planner never adds hidden config, secret, workflow, or private agent files.
            .filter(|(key, _)| {
                !key.split('/')
                    .any(|component| component.starts_with('.'))
            })
            .with_context(|| {
                format!(
                    "{operation} assignment '{id}' cannot create new file '{}': it must be an absent, unprotected repository-relative file with a plain portable name below an existing directory",
                    path.display()
                )
            })?;
        if let Some(existing) = file_set.iter().find(|existing| {
            portable_path_key(existing).is_some_and(|existing| {
                existing
                    .strip_prefix(&key)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        }) {
            anyhow::bail!(
                "{operation} assignment '{id}' new file '{}' differs only in letter case or Unicode form from '{}'",
                path.display(),
                existing.display()
            );
        }
        if state
            .new_files
            .insert(key, target.clone())
            .is_some_and(|earlier| earlier != target)
            || !new_files.insert(target)
        {
            anyhow::bail!(
                "{operation} assignment '{id}' repeats new file '{}'",
                path.display()
            );
        }
    }
    let semantic_symbols = normalize_semantic_values(&node.semantic_symbols)?;
    if let Some(unknown) = semantic_symbols
        .iter()
        .find(|symbol| !semantic_inventory.symbols.contains(*symbol))
    {
        anyhow::bail!(
            "{operation} assignment '{id}' references unknown semantic symbol '{unknown}'"
        );
    }
    let semantic_modules = normalize_semantic_values(&node.semantic_modules)?;
    if let Some(unknown) = semantic_modules
        .iter()
        .find(|module| !semantic_inventory.modules.contains(*module))
    {
        anyhow::bail!(
            "{operation} assignment '{id}' references unknown semantic module '{unknown}'"
        );
    }
    let decision_dependencies =
        normalize_decision_dependencies(&node.decision_dependencies, &id, operation)?;
    let scope_items = assigned_paths
        .len()
        .checked_add(new_files.len())
        .and_then(|count| count.checked_add(semantic_symbols.len()))
        .and_then(|count| count.checked_add(semantic_modules.len()))
        .context("provider planning scope item count overflowed")?;
    if scope_items > TASK_PROPOSAL_MAX_SCOPE_ITEMS_PER_ASSIGNMENT {
        anyhow::bail!(
            "{operation} assignment '{id}' contains {scope_items} scope items but at most {TASK_PROPOSAL_MAX_SCOPE_ITEMS_PER_ASSIGNMENT} are allowed"
        );
    }
    state.total_scope_items = state
        .total_scope_items
        .checked_add(scope_items)
        .context("provider planning total scope item count overflowed")?;
    if state.total_scope_items > TASK_PROPOSAL_MAX_TOTAL_SCOPE_ITEMS {
        anyhow::bail!(
            "{operation} contains more than {TASK_PROPOSAL_MAX_TOTAL_SCOPE_ITEMS} total scope items"
        );
    }

    let assignment = TaskAssignmentProposal {
        id: id.clone(),
        task: task.clone(),
        fragment_ids: fragment_ids.iter().cloned().collect(),
        assigned_paths: collapse_covered_paths(
            assigned_paths.iter().chain(&new_files).cloned().collect(),
        ),
        semantic_symbols,
        semantic_modules,
        decision_dependencies,
    };
    state
        .scoped_nodes
        .push((lineage.clone(), assignment.clone()));

    let is_leaf = node.child_assignments.is_empty();
    let mut normalized_children = Vec::with_capacity(node.child_assignments.len());
    let (descendant_fragment_ids, descendant_leaf_new_files) = if is_leaf {
        for fragment_id in &fragment_ids {
            if !state.leaf_fragment_ids.insert(fragment_id.clone()) {
                anyhow::bail!(
                    "{operation} maps fragment '{fragment_id}' to more than one executable leaf"
                );
            }
        }
        state.leaf_assignments.push(assignment.clone());
        (fragment_ids.clone(), new_files.clone())
    } else {
        let mut descendants = BTreeSet::new();
        let mut leaf_new_files = BTreeSet::new();
        for (child_index, child) in node.child_assignments.into_iter().enumerate() {
            let mut child_lineage = lineage.clone();
            child_lineage.push(child_index);
            let (normalized_child, child_fragments, child_leaf_new_files) =
                normalize_provider_assignment_tree(
                    child,
                    Some(&id),
                    depth.saturating_add(1),
                    child_lineage,
                    allowed_fragment_ids,
                    new_file_scope,
                    file_set,
                    semantic_inventory,
                    config,
                    operation,
                    state,
                )?;
            for child_path in normalized_child.owned_paths() {
                if !assignment.assigned_paths.iter().any(|parent_path| {
                    child_path == *parent_path || child_path.starts_with(parent_path)
                }) {
                    anyhow::bail!(
                        "{operation} child assignment '{}' owns path '{}' outside parent '{}' scope",
                        normalized_child.id,
                        child_path.display(),
                        id
                    );
                }
            }
            descendants.extend(child_fragments);
            leaf_new_files.extend(child_leaf_new_files);
            normalized_children.push(normalized_child);
        }
        if fragment_ids != descendants {
            anyhow::bail!(
                "{operation} internal assignment '{id}' fragment_ids must exactly match its descendant executable leaves"
            );
        }
        if let Some(orphan) = new_files
            .iter()
            .find(|path| !leaf_new_files.contains(*path))
        {
            anyhow::bail!(
                "{operation} internal assignment '{id}' declares new_file '{}' that no descendant executable leaf creates",
                orphan.display()
            );
        }
        (descendants, leaf_new_files)
    };

    Ok((
        ProviderTaskAssignmentTree {
            id,
            task,
            fragment_ids: fragment_ids.into_iter().collect(),
            assigned_paths: collapse_covered_paths(assigned_paths),
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            decision_dependencies: assignment.decision_dependencies,
            new_files: new_files.into_iter().collect(),
            child_assignments: normalized_children,
        },
        descendant_fragment_ids,
        descendant_leaf_new_files,
    ))
}

fn normalize_provider_fragment_ids(
    fragment_ids: Vec<String>,
    allowed_fragment_ids: &BTreeSet<String>,
    assignment_id: &str,
    operation: &str,
) -> Result<BTreeSet<String>> {
    if fragment_ids.is_empty() {
        anyhow::bail!(
            "{operation} assignment '{assignment_id}' must reference at least one fragment"
        );
    }
    let mut normalized = BTreeSet::new();
    for fragment_id in fragment_ids {
        let fragment_id = fragment_id.trim().to_string();
        if !allowed_fragment_ids.contains(&fragment_id) {
            anyhow::bail!(
                "{operation} assignment '{assignment_id}' references unavailable fragment '{fragment_id}'"
            );
        }
        if !normalized.insert(fragment_id.clone()) {
            anyhow::bail!(
                "{operation} assignment '{assignment_id}' repeats fragment '{fragment_id}'"
            );
        }
    }
    Ok(normalized)
}

fn normalize_decision_dependencies(
    values: &[String],
    assignment_id: &str,
    operation: &str,
) -> Result<Vec<String>> {
    let mut normalized = BTreeSet::new();
    for value in values {
        let reference = DecisionRef::new(value).with_context(|| {
            format!(
                "{operation} assignment '{assignment_id}' has an invalid design-decision dependency"
            )
        })?;
        normalized.insert(reference.question_key().to_string());
    }
    Ok(normalized.into_iter().collect())
}

fn validate_provider_decision_mapping(
    fragments: &[TaskSpecFragment],
    allowed_fragment_ids: &BTreeSet<String>,
    roots: &[ProviderTaskAssignmentTree],
    operation: &str,
) -> Result<()> {
    let mut keys_by_fragment = BTreeMap::new();
    let mut spec_keys = BTreeSet::new();
    for fragment in fragments {
        if !allowed_fragment_ids.contains(&fragment.id) {
            continue;
        }
        let keys = parse_declared_design_decisions(&fragment.text)?
            .into_iter()
            .map(|decision| decision.question_key)
            .collect::<BTreeSet<_>>();
        spec_keys.extend(keys.iter().cloned());
        if !keys.is_empty() {
            keys_by_fragment.insert(fragment.id.clone(), keys);
        }
    }

    let mut cited = BTreeSet::new();
    let mut unknown = Vec::new();
    collect_cited_decision_dependencies(roots, &spec_keys, &mut cited, &mut unknown);
    if let Some((assignment_id, key)) = unknown.first() {
        anyhow::bail!(
            "{operation} assignment '{assignment_id}' cites unknown design-decision dependency '{key}'"
        );
    }
    for key in &spec_keys {
        if !cited.contains(key) {
            anyhow::bail!(
                "{operation} does not map design-decision '{key}' onto any assignment; dependent dispatch is blocked until reconciled"
            );
        }
    }

    let mut effective = BTreeMap::new();
    for root in roots {
        collect_effective_decision_dependencies(root, &BTreeSet::new(), &mut effective);
    }
    validate_leaf_fragment_decision_coverage(roots, &keys_by_fragment, &effective, operation)
}

fn collect_cited_decision_dependencies(
    nodes: &[ProviderTaskAssignmentTree],
    spec_keys: &BTreeSet<String>,
    cited: &mut BTreeSet<String>,
    unknown: &mut Vec<(String, String)>,
) {
    for node in nodes {
        for key in &node.decision_dependencies {
            if spec_keys.contains(key) {
                cited.insert(key.clone());
            } else {
                unknown.push((node.id.clone(), key.clone()));
            }
        }
        collect_cited_decision_dependencies(&node.child_assignments, spec_keys, cited, unknown);
    }
}

fn collect_effective_decision_dependencies(
    node: &ProviderTaskAssignmentTree,
    ancestors: &BTreeSet<String>,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut keys = ancestors.clone();
    keys.extend(node.decision_dependencies.iter().cloned());
    out.insert(node.id.clone(), keys.clone());
    for child in &node.child_assignments {
        collect_effective_decision_dependencies(child, &keys, out);
    }
}

fn validate_leaf_fragment_decision_coverage(
    nodes: &[ProviderTaskAssignmentTree],
    keys_by_fragment: &BTreeMap<String, BTreeSet<String>>,
    effective: &BTreeMap<String, BTreeSet<String>>,
    operation: &str,
) -> Result<()> {
    for node in nodes {
        if node.child_assignments.is_empty() {
            let mapped = effective.get(&node.id).cloned().unwrap_or_default();
            for fragment_id in &node.fragment_ids {
                if let Some(required) = keys_by_fragment.get(fragment_id) {
                    for key in required {
                        if !mapped.contains(key) {
                            anyhow::bail!(
                                "{operation} assignment '{}' does not declare required design-decision dependency '{key}'; dependent dispatch is blocked until reconciled",
                                node.id
                            );
                        }
                    }
                }
            }
        } else {
            validate_leaf_fragment_decision_coverage(
                &node.child_assignments,
                keys_by_fragment,
                effective,
                operation,
            )?;
        }
    }
    Ok(())
}

fn validate_concurrent_tree_disjointness(
    scoped_nodes: &[(Vec<usize>, TaskAssignmentProposal)],
    operation: &str,
) -> Result<()> {
    let normalized = scoped_nodes
        .iter()
        .map(|(lineage, assignment)| Ok((lineage, normalize_task_scope(assignment)?)))
        .collect::<Result<Vec<_>>>()?;
    for left_index in 0..normalized.len() {
        let (left_lineage, left) = &normalized[left_index];
        for (right_lineage, right) in &normalized[left_index + 1..] {
            if lineage_is_ancestor(left_lineage, right_lineage)
                || lineage_is_ancestor(right_lineage, left_lineage)
            {
                continue;
            }
            let mut conflicts = Vec::new();
            collect_task_scope_conflicts(left, right, &mut conflicts);
            if let Some(conflict) = conflicts.first() {
                anyhow::bail!(
                    "{operation} concurrent assignments '{}' and '{}' overlap: {:?} between '{}' and '{}'",
                    conflict.left_assignment_id,
                    conflict.right_assignment_id,
                    conflict.kind,
                    conflict.left_value,
                    conflict.right_value
                );
            }
        }
    }
    Ok(())
}

fn lineage_is_ancestor(candidate: &[usize], descendant: &[usize]) -> bool {
    candidate.len() < descendant.len() && descendant.starts_with(candidate)
}

fn validate_completed_scope_not_reclaimed(
    scoped_nodes: &[(Vec<usize>, TaskAssignmentProposal)],
    completed_assignments: &[TaskAssignmentProposal],
    operation: &str,
) -> Result<()> {
    let completed = completed_assignments
        .iter()
        .map(normalize_task_scope)
        .collect::<Result<Vec<_>>>()?;
    for (_, assignment) in scoped_nodes {
        let candidate = normalize_task_scope(assignment)?;
        for completed_assignment in &completed {
            let mut conflicts = Vec::new();
            collect_task_scope_conflicts(&candidate, completed_assignment, &mut conflicts);
            if let Some(conflict) = conflicts.first() {
                anyhow::bail!(
                    "{operation} assignment '{}' reclaims completed scope from '{}': {:?} between '{}' and '{}'",
                    candidate.id,
                    completed_assignment.id,
                    conflict.kind,
                    conflict.left_value,
                    conflict.right_value
                );
            }
        }
    }
    Ok(())
}

fn append_provider_diagnostics(
    diagnostics: &mut TaskPathProposalDiagnostics,
    response: &LlmResponse,
    phase: &str,
) {
    diagnostics.notes.push(format!(
        "provider '{}' model '{}' supplied {phase} using {} token(s)",
        response.provider_id, response.model, response.usage.total_tokens
    ));
    diagnostics.notes.extend(
        response
            .proposal
            .notes
            .iter()
            .map(|note| format!("provider note: {note}")),
    );
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct NormalizedTaskExecutionFeedback {
    completed_assignment_ids: BTreeSet<String>,
    failed_assignment_ids: BTreeSet<String>,
    coverage_gap_fragment_ids: BTreeSet<String>,
    notes: Vec<String>,
}

fn normalize_execution_feedback(
    feedback: &TaskExecutionFeedback,
    proposal: &TaskDecompositionProposal,
    completed_fragment_ids: &BTreeSet<String>,
) -> Result<NormalizedTaskExecutionFeedback> {
    let item_count = feedback
        .completed_assignment_ids
        .len()
        .checked_add(feedback.failed_assignment_ids.len())
        .and_then(|count| count.checked_add(feedback.coverage_gap_fragment_ids.len()))
        .and_then(|count| count.checked_add(feedback.notes.len()))
        .context("execution feedback item count overflowed")?;
    if item_count == 0 {
        anyhow::bail!("re-planning requires at least one execution feedback item");
    }
    if item_count > PROVIDER_PLANNING_MAX_FEEDBACK_ITEMS {
        anyhow::bail!(
            "execution feedback contains {item_count} items but at most {PROVIDER_PLANNING_MAX_FEEDBACK_ITEMS} are allowed"
        );
    }
    let mut total_bytes = 0usize;
    for item in feedback
        .completed_assignment_ids
        .iter()
        .chain(&feedback.failed_assignment_ids)
        .chain(&feedback.coverage_gap_fragment_ids)
        .chain(&feedback.notes)
    {
        if item.len() > PROVIDER_PLANNING_MAX_FEEDBACK_ITEM_BYTES {
            anyhow::bail!(
                "execution feedback item contains {} bytes but at most {} are allowed",
                item.len(),
                PROVIDER_PLANNING_MAX_FEEDBACK_ITEM_BYTES
            );
        }
        total_bytes = total_bytes
            .checked_add(item.len())
            .context("execution feedback byte count overflowed")?;
        if total_bytes > PROVIDER_PLANNING_MAX_TOTAL_FEEDBACK_BYTES {
            anyhow::bail!(
                "execution feedback exceeds its {PROVIDER_PLANNING_MAX_TOTAL_FEEDBACK_BYTES}-byte aggregate limit"
            );
        }
    }
    let known_assignment_ids = proposal
        .assignments
        .iter()
        .map(|assignment| assignment.id.clone())
        .collect::<BTreeSet<_>>();
    let declared_fragment_ids = proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .collect::<BTreeSet<_>>();
    let completed_assignment_ids = normalize_feedback_ids(
        &feedback.completed_assignment_ids,
        &known_assignment_ids,
        "completed assignment",
    )?;
    let failed_assignment_ids = normalize_feedback_ids(
        &feedback.failed_assignment_ids,
        &known_assignment_ids,
        "failed assignment",
    )?;
    if let Some(overlap) = completed_assignment_ids
        .intersection(&failed_assignment_ids)
        .next()
    {
        anyhow::bail!("execution feedback marks assignment '{overlap}' both completed and failed");
    }
    let coverage_gap_fragment_ids = normalize_feedback_ids(
        &feedback.coverage_gap_fragment_ids,
        &declared_fragment_ids,
        "coverage gap fragment",
    )?;
    if let Some(completed) = coverage_gap_fragment_ids
        .iter()
        .find(|fragment_id| completed_fragment_ids.contains(*fragment_id))
    {
        anyhow::bail!(
            "execution feedback reports completed fragment '{completed}' as a coverage gap"
        );
    }
    let notes = feedback
        .notes
        .iter()
        .map(|note| note.trim())
        .filter(|note| !note.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if completed_assignment_ids.is_empty()
        && failed_assignment_ids.is_empty()
        && coverage_gap_fragment_ids.is_empty()
        && notes.is_empty()
    {
        anyhow::bail!("re-planning requires non-empty normalized execution feedback");
    }
    Ok(NormalizedTaskExecutionFeedback {
        completed_assignment_ids,
        failed_assignment_ids,
        coverage_gap_fragment_ids,
        notes,
    })
}

fn normalize_feedback_ids(
    values: &[String],
    known_values: &BTreeSet<String>,
    label: &str,
) -> Result<BTreeSet<String>> {
    let mut normalized = BTreeSet::new();
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            anyhow::bail!("execution feedback {label} id cannot be empty");
        }
        if !known_values.contains(value) {
            anyhow::bail!("execution feedback names unknown {label} '{value}'");
        }
        if !normalized.insert(value.to_string()) {
            anyhow::bail!("execution feedback repeats {label} '{value}'");
        }
    }
    Ok(normalized)
}

// Keep edit text available for semantic inference while omitting direct
// prohibition and reference objects, and validation commands.
fn fragment_target_text(text: &str) -> String {
    const VALIDATION_CLAUSES: &[&str] = &[
        "validate with",
        "verify with",
        "test with",
        "cargo test",
        "cargo check",
    ];
    let mut targets = Vec::new();
    for sentence in text.lines().flat_map(|line| goal_sentences(line).0) {
        let words = sentence
            .iter()
            .map(|word| word.plain().trim_matches(['*', '_', '(']).to_string())
            .collect::<Vec<_>>();
        let mut index = 0;
        while index < words.len() {
            let rest = &words[index..];
            let starts_validation = (index == 0
                || matches!(words[index - 1].as_str(), "and" | "then"))
                && (VALIDATION_CLAUSES
                    .iter()
                    .any(|phrase| goal_phrase_len(rest, phrase, '`').is_some())
                    || (rest[0].trim_matches('`') == "run"
                        && validation_run_has_command(&rest[1..])));
            if starts_validation {
                break;
            }
            if let Some(end) = non_edit_object_end(rest, &sentence[index..]) {
                index += end;
            } else {
                targets.push(sentence[index].raw);
                index += 1;
            }
        }
    }
    targets.join(" ")
}

fn validation_run_has_command(words: &[String]) -> bool {
    const TOOLS: &[&str] = &[
        "cargo",
        "pytest",
        "python",
        "python3",
        "npm",
        "pnpm",
        "yarn",
        "node",
        "go",
        "make",
        "just",
        "nix",
        "sh",
        "bash",
        "zsh",
        "shellcheck",
        "ruff",
        "eslint",
    ];
    let starts_quote = |word: &str| word.starts_with(['`', '"', '\'']);
    if words.first().is_some_and(|word| starts_quote(word)) {
        return true;
    }
    let label_len = [
        "the unit tests",
        "the tests",
        "unit tests",
        "the checks",
        "tests",
        "checks",
    ]
    .iter()
    .find_map(|label| goal_phrase_len(words, label, '`'))
    .unwrap_or(0);
    let command_index = label_len
        + usize::from(
            label_len > 0
                && matches!(
                    words.get(label_len).map(String::as_str),
                    Some("with" | "via" | "using")
                ),
        );
    words.get(command_index).is_some_and(|command| {
        starts_quote(command)
            || TOOLS.contains(&command.as_str())
            || command.starts_with("scripts/")
            || command.starts_with("./")
            || Path::new(command)
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| matches!(extension, "py" | "sh" | "bash" | "ps1"))
            || (label_len > 0 && looks_like_repo_relative_path(command))
    })
}

fn goal_phrase_len(words: &[String], phrase: &str, wrapper: char) -> Option<usize> {
    let prefix = phrase.split_whitespace();
    let length = prefix.clone().count();
    words
        .get(..length)?
        .iter()
        .map(|word| word.trim_matches(wrapper))
        .eq(prefix)
        .then_some(length)
}

fn non_edit_object_end(words: &[String], sentence: &[GoalWord<'_>]) -> Option<usize> {
    const NEGATIONS: &[&str] = &[
        "do not",
        "don't",
        "don’t",
        "must not",
        "mustn't",
        "mustn’t",
        "never",
    ];
    const REFERENCES: &[&str] = &[
        "no changes to",
        "follow the style in",
        "following the style in",
        "refer to",
        "for reference",
        "see",
    ];
    if sentence.first()?.quoted {
        return None;
    }
    let verb = words.first()?.as_str();
    let keep = matches!(verb, "leave" | "keep");
    let prefix = if keep {
        1
    } else if let Some(length) = REFERENCES
        .iter()
        .find_map(|phrase| goal_phrase_len(words, phrase, '*'))
    {
        length
    } else {
        let length = matches!(verb, "without" | "avoid")
            .then_some(1)
            .or_else(|| {
                NEGATIONS
                    .iter()
                    .find_map(|phrase| goal_phrase_len(words, phrase, '*'))
            })?;
        let action = words.get(length)?.as_str();
        let action = action
            .strip_suffix("ing")
            .map_or(action, |stem| match stem {
                "chang" => "change",
                "delet" => "delete",
                "remov" => "remove",
                "rewrit" => "rewrite",
                "updat" => "update",
                _ => stem,
            });
        if action != "touch"
            && !FILE_EDIT_VERBS.contains(&action)
            && !REMOVE_VERBS.contains(&action)
        {
            return None;
        }
        length + 1
    };

    let mut end = goal_object_end(words, sentence, prefix)?;
    while let Some(separator) = words.get(end) {
        let next = if matches!(separator.as_str(), "and" | "or") {
            end + 1
        } else if sentence[end - 1].ends_with_comma() {
            end
        } else {
            break;
        };
        let Some(next_end) = goal_object_end(words, sentence, next) else {
            break;
        };
        end = next_end;
    }
    if keep {
        if !matches!(words.get(end)?.as_str(), "untouched" | "unchanged") {
            return None;
        }
        end += 1;
    }
    Some(end)
}

fn goal_object_end(words: &[String], sentence: &[GoalWord<'_>], start: usize) -> Option<usize> {
    const MODIFIERS: &[&str] = &[
        "the",
        "this",
        "that",
        "any",
        "existing",
        "other",
        "unrelated",
        "remaining",
        "file",
        "files",
        "directory",
        "under",
    ];
    let start = start
        + words
            .get(start..)?
            .iter()
            .take_while(|word| MODIFIERS.contains(&word.as_str()))
            .count();
    let object = sentence.get(start)?;
    if object.raw.starts_with('[') {
        return sentence[start..]
            .iter()
            .position(|word| word.raw.contains("]("))
            .map(|offset| start + offset + 1);
    }
    // An extensionless name can be a direct object, too, when it stands alone.
    let standalone = object.ends_with_comma()
        || words
            .get(start + 1)
            .is_none_or(|next| matches!(next.as_str(), "and" | "or" | "unchanged" | "untouched"));
    (object.is_path_like()
        || (standalone
            && !FILE_EDIT_VERBS.contains(&words[start].as_str())
            && words[start].chars().any(char::is_alphanumeric)))
    .then_some(start + 1)
}

// A single named edit object or an explicitly spelled code identifier can
// introduce new work even under a structured lead-in. Descriptions such as
// "session setup" and "validation messages" are treated as refinements there.
fn continuation_target_text(text: &str) -> (String, bool) {
    let normalized = normalize_text(text);
    let mut words = normalized
        .split_whitespace()
        .skip_while(|word| matches!(*word, "also" | "please" | "then"));
    let verb = words.next();
    let mut identifiers = Vec::new();
    if matches!(
        verb,
        Some(
            "edit"
                | "update"
                | "change"
                | "modify"
                | "fix"
                | "repair"
                | "harden"
                | "refactor"
                | "rename"
                | "remove"
                | "document"
                | "add"
        )
    ) {
        let object = words
            .skip_while(|word| matches!(*word, "the" | "repository"))
            .take_while(|word| {
                !matches!(
                    *word,
                    "to" | "for" | "by" | "so" | "in" | "inside" | "with" | "against"
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        identifiers.extend(
            object
                .split(" and ")
                .map(|object| {
                    let object = [" as well", " too", " also"]
                        .iter()
                        .find_map(|suffix| object.strip_suffix(suffix))
                        .unwrap_or(object);
                    [" module", " function", " symbol"]
                        .iter()
                        .find_map(|suffix| object.strip_suffix(suffix))
                        .unwrap_or(object)
                })
                .filter(|object| {
                    object.split_whitespace().count() == 1 || *object == "release notes"
                })
                .map(str::to_string),
        );
    }
    let has_edit_object = !identifiers.is_empty();
    identifiers.extend(
        text.split_whitespace()
            .filter(|word| word.contains('_') || word.contains("::"))
            .map(str::to_string),
    );
    identifiers.extend(
        text.split('`')
            .skip(1)
            .step_by(2)
            .filter(|span| {
                span.chars()
                    .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | ':'))
            })
            .map(str::to_string),
    );
    (identifiers.join(" "), has_edit_object)
}

fn unique_rust_file_scope(target: &str, files: &BTreeSet<PathBuf>) -> Option<BTreeSet<PathBuf>> {
    let mut words = target.split_whitespace();
    let name = words.next()?;
    if !words.all(|word| word.eq_ignore_ascii_case(name)) {
        return None;
    }
    // Require a unique Rust filename before overriding broader symbol inference.
    let mut matches = files.iter().filter(|file| {
        is_rust_source_path(file)
            && file
                .file_stem()
                .is_some_and(|stem| stem.eq_ignore_ascii_case(name))
    });
    let path = matches.next()?;
    matches
        .next()
        .is_none()
        .then(|| BTreeSet::from([path.clone()]))
}

fn propose_fragment_scope(
    fragment: &TaskSpecFragment,
    target: &str,
    files: &[PathBuf],
    file_set: &BTreeSet<PathBuf>,
    semantic_map: Option<&repo_semantic::SemanticRepoMap>,
    bounded_scope: Option<&BTreeSet<PathBuf>>,
) -> Result<ProposedFragmentScope> {
    let matchable_files = bounded_scope.unwrap_or(file_set);
    let normalized_text = normalize_text(target);
    let mut explicit_paths = bounded_scope.cloned().unwrap_or_default();
    let mut broad_semantic_paths = BTreeSet::new();
    let mut exact_symbol_paths = BTreeSet::new();
    let mut semantic_symbols = BTreeSet::new();
    let mut semantic_modules = BTreeSet::new();

    // Named scopes are authoritative for this fragment, including code spans.
    // Documentation and filename heuristics only infer paths for unbounded text.
    if bounded_scope.is_none() {
        propose_docs_paths(&normalized_text, file_set, &mut explicit_paths);
        propose_non_rust_identifier_paths(&normalized_text, files, &mut explicit_paths);
    }

    if let Some(map) = semantic_map {
        for file in &map.files {
            if !matchable_files.contains(&file.path) {
                continue;
            }
            if identifier_matches(&normalized_text, &file.path) {
                broad_semantic_paths.insert(file.path.clone());
            }
            if module_matches(&normalized_text, &file.module_path) {
                broad_semantic_paths.insert(file.path.clone());
                semantic_modules.insert(file.module_path.join("::"));
            }
        }
        for symbol in &map.symbols {
            if !matchable_files.contains(&symbol.file)
                || !(identifier_matches_text(&normalized_text, &symbol.name)
                    || qualified_path_matches(&normalized_text, &symbol.qualified_path))
            {
                continue;
            }
            let qualified = symbol.qualified_path.join("::");
            if symbol.kind == repo_semantic::SemanticSymbolKind::Module {
                broad_semantic_paths.insert(symbol.file.clone());
                semantic_modules.insert(qualified);
            } else {
                exact_symbol_paths.insert(symbol.file.clone());
                semantic_symbols.insert(qualified);
            }
        }
    } else {
        for file in matchable_files {
            if is_rust_source_path(file) && identifier_matches(&normalized_text, file) {
                broad_semantic_paths.insert(file.clone());
            }
        }
    }

    let suppressed_broad_paths = if exact_symbol_paths.is_empty() {
        explicit_paths.extend(broad_semantic_paths);
        0
    } else {
        let suppressed = broad_semantic_paths
            .difference(&exact_symbol_paths)
            .filter(|path| !explicit_paths.contains(*path))
            .count();
        explicit_paths.extend(exact_symbol_paths);
        semantic_modules.clear();
        suppressed
    };

    Ok(ProposedFragmentScope {
        assignment: with_inferred_decision_dependencies(TaskAssignmentProposal {
            id: fragment.id.clone(),
            task: fragment.text.clone(),
            fragment_ids: vec![fragment.id.clone()],
            assigned_paths: collapse_covered_paths(explicit_paths),
            semantic_symbols: semantic_symbols.into_iter().collect(),
            semantic_modules: semantic_modules.into_iter().collect(),
            decision_dependencies: Vec::new(),
        })?,
        suppressed_broad_paths,
    })
}

struct ProposedFragmentScope {
    assignment: TaskAssignmentProposal,
    suppressed_broad_paths: usize,
}

fn module_matches(normalized_text: &str, module_path: &[String]) -> bool {
    module_path
        .last()
        .is_some_and(|module| identifier_matches_text(normalized_text, module))
        || qualified_path_matches(normalized_text, module_path)
}

fn coalesce_overlapping_assignments(
    candidates: Vec<TaskAssignmentProposal>,
) -> Result<Vec<TaskAssignmentProposal>> {
    let mut assignments: Vec<TaskAssignmentProposal> = Vec::new();
    for candidate in candidates {
        let mut merged = candidate;
        let mut index = 0;
        while index < assignments.len() {
            let overlap =
                !task_assignment_disjointness(&[assignments[index].clone(), merged.clone()])?
                    .disjoint;
            if overlap {
                let existing = assignments.remove(index);
                merged = merge_assignment_proposals(existing, merged);
                index = 0;
            } else {
                index += 1;
            }
        }
        assignments.push(merged);
    }
    assignments.sort_by(|left, right| left.fragment_ids.cmp(&right.fragment_ids));
    for (index, assignment) in assignments.iter_mut().enumerate() {
        assignment.id = format!("assignment-{:03}", index + 1);
    }
    Ok(assignments)
}

fn merge_assignment_proposals(
    left: TaskAssignmentProposal,
    right: TaskAssignmentProposal,
) -> TaskAssignmentProposal {
    let mut fragment_ids = left
        .fragment_ids
        .into_iter()
        .chain(right.fragment_ids)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    fragment_ids.sort();
    let assigned_paths = collapse_covered_paths(
        left.assigned_paths
            .into_iter()
            .chain(right.assigned_paths)
            .collect(),
    );
    let semantic_symbols = left
        .semantic_symbols
        .into_iter()
        .chain(right.semantic_symbols)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let semantic_modules = left
        .semantic_modules
        .into_iter()
        .chain(right.semantic_modules)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut decision_dependencies = left.decision_dependencies;
    decision_dependencies.extend(right.decision_dependencies);
    decision_dependencies.sort();
    decision_dependencies.dedup();
    TaskAssignmentProposal {
        id: fragment_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "assignment".to_string()),
        task: format!("{}\n{}", left.task, right.task),
        fragment_ids,
        assigned_paths,
        semantic_symbols,
        semantic_modules,
        decision_dependencies,
    }
}

/// Validate only the core text grammar and bounds. This deliberately has no
/// repository argument, inventory/status, runtime, store or provider access.
pub(crate) fn validate_task_spec_input(title: &str, body: &str) -> Result<()> {
    task_spec_fragments(title, body).map(|_| ())
}

fn task_spec_fragments(title: &str, body: &str) -> Result<Vec<TaskSpecFragment>> {
    let total_bytes = title
        .len()
        .checked_add(body.len())
        .context("task spec byte length overflowed")?;
    if total_bytes > TASK_SPEC_MAX_TOTAL_BYTES {
        anyhow::bail!(
            "task spec contains {total_bytes} bytes but at most {TASK_SPEC_MAX_TOTAL_BYTES} are allowed"
        );
    }

    let mut texts = Vec::new();
    push_fragment_text(&mut texts, normalize_fragment_text(title))?;
    let mut paragraph = String::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            push_fragment_text(&mut texts, std::mem::take(&mut paragraph))?;
            continue;
        }
        let (line_text, starts_fragment) = strip_markdown_fragment_marker(trimmed);
        if starts_fragment {
            push_fragment_text(&mut texts, std::mem::take(&mut paragraph))?;
        } else if !paragraph.is_empty() {
            paragraph.push(' ');
        }
        paragraph.push_str(line_text);
    }
    push_fragment_text(&mut texts, paragraph)?;
    if texts.is_empty() {
        anyhow::bail!("task spec must contain at least one non-empty fragment");
    }

    Ok(texts
        .into_iter()
        .enumerate()
        .map(|(index, text)| TaskSpecFragment {
            id: format!("fragment-{:03}", index + 1),
            text,
        })
        .collect())
}

fn push_fragment_text(fragments: &mut Vec<String>, text: String) -> Result<()> {
    if text.is_empty() {
        return Ok(());
    }
    if text.len() > TASK_SPEC_MAX_FRAGMENT_BYTES {
        anyhow::bail!(
            "task spec fragment contains {} bytes but at most {} are allowed",
            text.len(),
            TASK_SPEC_MAX_FRAGMENT_BYTES
        );
    }
    if fragments.len() >= TASK_SPEC_MAX_FRAGMENTS {
        anyhow::bail!(
            "task spec contains more than {} fragments",
            TASK_SPEC_MAX_FRAGMENTS
        );
    }
    fragments.push(text);
    Ok(())
}

fn normalize_fragment_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_markdown_fragment_marker(line: &str) -> (&str, bool) {
    if let Some(stripped) = line.strip_prefix('#') {
        return (stripped.trim_start_matches('#').trim(), true);
    }
    for marker in ["- ", "* ", "+ "] {
        if let Some(stripped) = line.strip_prefix(marker) {
            return (stripped.trim(), true);
        }
    }
    if let Some((number, stripped)) = line.split_once(". ") {
        if !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) {
            return (stripped.trim(), true);
        }
    }
    (line, false)
}

pub fn propose_task_paths(repo: &Path, title: &str, body: &str) -> Result<Vec<PathBuf>> {
    Ok(propose_task_path_proposal(repo, title, body)?.paths)
}

pub fn propose_task_path_proposal(
    repo: &Path,
    title: &str,
    body: &str,
) -> Result<TaskPathProposal> {
    let text = format!("{title}\n{body}");
    let targets = fragment_target_text(&text);
    let normalized_text = normalize_text(&targets);
    let mut diagnostics = TaskPathProposalDiagnostics::default();
    let inventory = collect_planning_files(repo, title, body, &mut diagnostics)?;
    let files = inventory.files;
    let file_set = files.iter().cloned().collect::<BTreeSet<_>>();
    let mut proposed = BTreeSet::new();

    let named = match_named_paths_in_text(&targets, &file_set);
    proposed.extend(named.resolved);
    diagnostics.notes.extend(named.notes);

    propose_docs_paths(&normalized_text, &file_set, &mut proposed);
    propose_non_rust_identifier_paths(&normalized_text, &files, &mut proposed);
    propose_rust_paths(
        repo,
        &normalized_text,
        &file_set,
        &inventory.nested_repository_boundaries,
        &mut proposed,
        &mut diagnostics,
    );

    if proposed.is_empty() && file_set.contains(Path::new("README.md")) {
        proposed.insert(PathBuf::from("README.md"));
    }

    Ok(TaskPathProposal {
        paths: collapse_covered_paths(proposed),
        diagnostics,
    })
}

pub fn paths_overlap(left: &Path, right: &Path) -> bool {
    left == right || left.starts_with(right) || right.starts_with(left)
}

pub fn any_path_overlaps<'a>(
    target_paths: &[PathBuf],
    candidate_paths: impl IntoIterator<Item = &'a PathBuf>,
) -> Vec<PathBuf> {
    candidate_paths
        .into_iter()
        .filter(|candidate| {
            target_paths
                .iter()
                .any(|target| paths_overlap(target, candidate))
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn propose_docs_paths(
    normalized_text: &str,
    file_set: &BTreeSet<PathBuf>,
    proposed: &mut BTreeSet<PathBuf>,
) {
    if contains_phrase(normalized_text, "readme") && file_set.contains(Path::new("README.md")) {
        proposed.insert(PathBuf::from("README.md"));
    }
    if (contains_phrase(normalized_text, "release notes")
        || contains_phrase(normalized_text, "release_notes"))
        && file_set.contains(Path::new("RELEASE_NOTES.md"))
    {
        proposed.insert(PathBuf::from("RELEASE_NOTES.md"));
    }
    if contains_phrase(normalized_text, "documentation")
        || contains_phrase(normalized_text, "docs")
        || contains_phrase(normalized_text, "doc")
    {
        let docs_paths = file_set
            .iter()
            .filter(|path| is_conventional_documentation_path(path))
            .cloned()
            .collect::<Vec<_>>();
        if docs_paths.is_empty() && file_set.contains(Path::new("README.md")) {
            proposed.insert(PathBuf::from("README.md"));
        } else {
            proposed.extend(docs_paths);
        }
    }
}

fn propose_rust_paths(
    repo: &Path,
    normalized_text: &str,
    file_set: &BTreeSet<PathBuf>,
    nested_repository_boundaries: &[PathBuf],
    proposed: &mut BTreeSet<PathBuf>,
    diagnostics: &mut TaskPathProposalDiagnostics,
) {
    match repo_semantic::scan_repository_with_exclusions(
        repo,
        Some(file_set),
        nested_repository_boundaries,
    ) {
        Ok(map) => {
            for file in &map.files {
                if !file_set.contains(&file.path) {
                    continue;
                }
                if identifier_matches(normalized_text, &file.path) {
                    proposed.insert(file.path.clone());
                }
                if let Some(module) = file.module_path.last() {
                    if identifier_matches_text(normalized_text, module) {
                        proposed.insert(file.path.clone());
                    }
                }
            }

            for symbol in &map.symbols {
                if file_set.contains(&symbol.file)
                    && (identifier_matches_text(normalized_text, &symbol.name)
                        || qualified_path_matches(normalized_text, &symbol.qualified_path))
                {
                    proposed.insert(symbol.file.clone());
                }
            }
        }
        Err(_) => {
            diagnostics.degraded = true;
            diagnostics
                .notes
                .push("semantic scan failed; used filename-only Rust matching".to_string());
            for file in file_set {
                if file
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
                    && identifier_matches(normalized_text, file)
                {
                    proposed.insert(file.clone());
                }
            }
        }
    }
}

fn identifier_matches(normalized_text: &str, path: &Path) -> bool {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| identifier_matches_text(normalized_text, stem))
}

fn identifier_matches_text(normalized_text: &str, identifier: &str) -> bool {
    identifier_phrases(identifier).into_iter().any(|phrase| {
        let normalized_phrase = normalize_text(&phrase);
        identifier_phrase_matches(normalized_text, &normalized_phrase)
    })
}

fn identifier_phrase_matches(normalized_text: &str, phrase: &str) -> bool {
    let words = phrase.split_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        [] => false,
        [word] if is_common_weak_identifier(word) => false,
        [word] if word.len() < 4 => contains_standalone_token(normalized_text, word),
        _ => contains_phrase(normalized_text, phrase),
    }
}

fn qualified_path_matches(normalized_text: &str, qualified_path: &[String]) -> bool {
    let phrase = qualified_path.join(" ");
    !phrase.trim().is_empty() && contains_phrase(normalized_text, &phrase)
}

fn contains_standalone_token(text: &str, token: &str) -> bool {
    text.split_whitespace().any(|word| word == token)
}

fn is_common_weak_identifier(identifier: &str) -> bool {
    matches!(identifier, "new" | "run" | "status")
}

fn identifier_phrases(identifier: &str) -> Vec<String> {
    let mut phrases = BTreeSet::new();
    let lowered = identifier.trim().to_ascii_lowercase();
    if !lowered.is_empty() {
        phrases.insert(lowered.clone());
        phrases.insert(lowered.replace('_', " "));
        phrases.insert(lowered.replace('-', " "));
    }
    let camel = split_camel_words(identifier);
    if camel.len() > 1 {
        phrases.insert(camel.join(" ").to_ascii_lowercase());
    }
    phrases
        .into_iter()
        .filter(|phrase| !phrase.trim().is_empty())
        .collect()
}

fn split_camel_words(identifier: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for ch in identifier.chars() {
        if ch == '_' || ch == '-' {
            if !current.is_empty() {
                words.push(current.clone());
                current.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            words.push(current.clone());
            current.clear();
        }
        current.push(ch);
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

struct PlanningFileInventory {
    files: Vec<PathBuf>,
    nested_repository_boundaries: Vec<PathBuf>,
}

fn collect_planning_files(
    repo: &Path,
    title: &str,
    body: &str,
    diagnostics: &mut TaskPathProposalDiagnostics,
) -> Result<PlanningFileInventory> {
    let RepositoryFileInventory {
        mut files,
        nested_repository_boundaries,
    } = collect_repo_file_inventory(repo).context("repository inventory failed")?;
    record_nested_repository_boundaries(diagnostics, &nested_repository_boundaries);

    let mut file_set = files.iter().cloned().collect::<BTreeSet<_>>();
    for path in
        named_paths_present_on_disk(repo, &fragment_target_text(&format!("{title}\n{body}")))
    {
        if nested_repository_boundaries
            .iter()
            .any(|boundary| path.starts_with(boundary))
        {
            continue;
        }
        // A case-insensitive filesystem can open the same inventoried path
        // using another spelling. Keep the canonical inventory spelling.
        if file_set.contains(&path)
            || file_set
                .iter()
                .any(|file| file.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
        {
            continue;
        }
        if file_set.insert(path.clone()) {
            diagnostics.notes.push(format!(
                "included explicitly named path '{}' that was not in the Git-visible inventory",
                path.display()
            ));
            files.push(path);
        }
    }
    files.sort();
    Ok(PlanningFileInventory {
        files,
        nested_repository_boundaries,
    })
}

fn record_nested_repository_boundaries(
    diagnostics: &mut TaskPathProposalDiagnostics,
    boundaries: &[PathBuf],
) {
    if boundaries.is_empty() {
        return;
    }
    let sorted = boundaries.iter().collect::<BTreeSet<_>>();
    let total = sorted.len();
    let listed = sorted
        .iter()
        .take(REPOSITORY_INVENTORY_MAX_REPORTED_NESTED_BOUNDARIES)
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if total > REPOSITORY_INVENTORY_MAX_REPORTED_NESTED_BOUNDARIES {
        diagnostics.notes.push(format!(
            "repository inventory treated nested repositories as opaque boundaries and excluded their contents (total {total}; showing first {REPOSITORY_INVENTORY_MAX_REPORTED_NESTED_BOUNDARIES} sorted paths): {listed}"
        ));
    } else {
        diagnostics.notes.push(format!(
            "repository inventory treated nested repositories as opaque boundaries and excluded their contents (total {total}): {listed}"
        ));
    }
}

fn named_paths_present_on_disk(repo: &Path, text: &str) -> Vec<PathBuf> {
    extract_path_like_tokens(text)
        .into_iter()
        .filter_map(|token| resolve_named_repo_file(repo, Path::new(&token)))
        .collect()
}

struct NamedPathMatch {
    resolved: BTreeSet<PathBuf>,
    unresolved: Vec<String>,
    notes: Vec<String>,
}

fn match_named_paths_in_text(text: &str, file_set: &BTreeSet<PathBuf>) -> NamedPathMatch {
    let mut resolved = BTreeSet::new();
    let mut unresolved = Vec::new();
    let mut notes = Vec::new();
    let mut declared = BTreeSet::new();
    for scope in explicit_scope_declarations(text) {
        declared.extend(extract_path_tokens(scope, Some(file_set)));
        let bare = scope.trim_matches(['`', '\'', '"']);
        if !bare.contains(char::is_whitespace)
            && file_set
                .range(PathBuf::from(bare)..)
                .next()
                .is_some_and(|file| file.starts_with(bare))
        {
            declared.insert(bare.to_string());
        }
    }
    let mut tokens = declared.clone();
    tokens.extend(extract_path_tokens(text, Some(file_set)));
    let (direct_target, _) = continuation_target_text(text);
    let folded_extensionless = direct_target
        .split_whitespace()
        .filter(|word| {
            !tokens.iter().any(|token| token.eq_ignore_ascii_case(word))
                && file_set.iter().any(|file| {
                    file.components().count() == 1
                        && file.extension().is_none()
                        && file
                            .as_os_str()
                            .to_str()
                            .is_some_and(|name| name.bytes().any(|byte| byte.is_ascii_lowercase()))
                        && file.as_os_str().eq_ignore_ascii_case(word)
                })
        })
        .map(str::to_string)
        .collect::<Vec<_>>();
    tokens.extend(folded_extensionless);
    for token in tokens {
        let matches = resolve_path_token(&token, file_set, declared.contains(&token), &mut notes);
        if matches.is_empty() {
            unresolved.push(token);
        } else {
            resolved.extend(matches);
        }
    }
    NamedPathMatch {
        resolved,
        unresolved,
        notes,
    }
}

/// Words and phrases that can exclude, restrict, defer, compare or merely cite a
/// named file. A goal containing any of them is never admitted, because which
/// file they apply to cannot be decided from the words alone. Matched against
/// whole lowercase words without apostrophes, with `-` read as a space.
const NAMED_FILE_GOAL_BLOCKERS: &[&str] = &[
    // Negation and prohibition; every `n't` contraction is matched separately.
    "no",
    "not",
    "never",
    "none",
    "nothing",
    "neither",
    "nor",
    "cannot",
    "cant",
    "dont",
    "doesnt",
    "didnt",
    "shouldnt",
    "mustnt",
    "wont",
    "wouldnt",
    "couldnt",
    "isnt",
    "arent",
    "without",
    "avoid",
    "avoiding",
    "refrain",
    "forbid",
    "forbidden",
    "prohibit",
    "prohibited",
    "disallowed",
    "banned",
    "stop",
    // Restriction and exclusion.
    "except",
    "excepting",
    "exclude",
    "excluded",
    "excludes",
    "excluding",
    "besides",
    "only",
    "solely",
    "skip",
    "skipping",
    "ignore",
    "ignoring",
    "omit",
    "omitting",
    "leave",
    "leaving",
    "keep",
    "keeping",
    "preserve",
    "preserving",
    "protect",
    "protected",
    "retain",
    "stay",
    "stays",
    "remain",
    "remains",
    "unchanged",
    "untouched",
    "unmodified",
    "unaltered",
    "intact",
    "alone",
    "readonly",
    "read only",
    "frozen",
    "locked",
    "immutable",
    "as is",
    "non goal",
    "non goals",
    "nongoal",
    "nongoals",
    "out of scope",
    "off limits",
    "hands off",
    // Deferral.
    "later",
    "defer",
    "deferred",
    "postpone",
    "postponed",
    "until",
    "wait",
    // Comparison and citation.
    "instead",
    "rather",
    "unlike",
    "like",
    "similar",
    "versus",
    "vs",
    "compare",
    "compared",
    "example",
    "examples",
    "eg",
    "e g",
    "hypothetical",
    "hypothetically",
    // Exclusion and deferral phrases.
    "aside from",
    "apart from",
    "disregard",
    "hold off",
    "other than",
    // Requests for an answer or a preview.
    "check whether",
    "clarify",
    "dry run",
    "just tell",
    "let me know",
    "report on",
    "tell me",
];

/// A sentence that starts with one of these asks for an answer, not an edit.
const READ_ONLY_REQUESTS: &[&str] = &[
    "analyse",
    "analyze",
    "audit",
    "describe",
    "discuss",
    "explain",
    "inspect",
    "investigate",
    "propose",
    "review",
    "study",
    "suggest",
    "summarise",
    "summarize",
];

/// Edit verbs whose direct object may be the file, or `<something> in <file>`.
const FILE_EDIT_VERBS: &[&str] = &[
    "adjust", "change", "correct", "edit", "extend", "fix", "harden", "improve", "modify", "patch",
    "polish", "refactor", "repair", "rewrite", "simplify", "tighten", "update",
];

/// Edit verbs that act on something inside the file; the file is never their
/// direct object.
const CONTENT_EDIT_VERBS: &[&str] = &["document", "handle", "implement", "replace", "resolve"];
const INSERT_VERBS: &[&str] = &["add", "append", "insert"];
const REMOVE_VERBS: &[&str] = &["delete", "drop", "remove", "strip"];

/// Words that point back at an already named file. A sentence without a path may
/// not use them, because it could take that file out of the request again.
const FILE_REFERENTS: &[&str] = &[
    "another", "both", "either", "file", "files", "first", "former", "it", "last", "latter", "one",
    "ones", "other", "others", "second", "that", "them", "these", "third", "this", "those",
];

/// An object that starts with one of these asks a question or addresses a person.
const QUESTION_OBJECTS: &[&str] = &[
    "how", "if", "me", "us", "what", "when", "where", "whether", "which", "who", "why",
];

/// Parts of a prose document. `fix the <part> in <document>` edits the document;
/// any other object, such as `issues` or `findings`, may only be recorded there.
const DOCUMENT_PARTS: &[&str] = &[
    "caption",
    "description",
    "formatting",
    "grammar",
    "heading",
    "headings",
    "instructions",
    "introduction",
    "link",
    "links",
    "paragraph",
    "paragraphs",
    "punctuation",
    "section",
    "sections",
    "sentence",
    "sentences",
    "spelling",
    "table",
    "tables",
    "text",
    "title",
    "typo",
    "typos",
    "wording",
];

/// Words that make a neighbouring file the thing referred to, not the edited file.
const FILE_RELATIONS: &[&str] = &[
    "call",
    "caller",
    "callers",
    "calls",
    "consumers",
    "link",
    "links",
    "mention",
    "mentions",
    "pointer",
    "pointers",
    "reference",
    "references",
    "users",
];

/// Further words between an edit verb and `in <file>` that make the file a source.
const SOURCE_WORDS: &[&str] = &[
    "according",
    "after",
    "against",
    "based",
    "because",
    "before",
    "by",
    "defined",
    "described",
    "documented",
    "explained",
    "following",
    "from",
    "listed",
    "mentioned",
    "noted",
    "per",
    "reported",
    "shown",
    "since",
    "specified",
    "than",
    "that",
    "using",
    "via",
    "when",
    "where",
    "which",
    "while",
    "with",
];

/// Whether a goal names every assigned file itself as the object of an explicit
/// edit instruction. Each path-like word must be one exact tracked file or the
/// unique file with that bare name, stand where its sentence names the edited
/// file, and together they must equal the assigned scope. Everything else fails:
/// inferred files, directories, glob patterns, traversal, missing files, and any
/// goal with excluding, deferring, comparing or illustrating words.
pub(crate) fn goal_explicitly_names_files(
    text: &str,
    files: &BTreeSet<PathBuf>,
    assigned: &[PathBuf],
) -> bool {
    // A hidden line break leaves the requested text itself ambiguous, and the
    // word rules below read English only.
    if text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{2028}' | '\u{2029}')
            || (c.is_alphabetic() && !c.is_ascii())
    }) {
        return false;
    }
    let (sentences, quotes_closed) = goal_sentences(text);
    if !quotes_closed {
        return false;
    }
    let mut named = BTreeSet::new();
    for sentence in sentences {
        if sentence.is_empty() || confirms_exact_scope(&sentence) {
            continue;
        }
        let plain = plain_goal_words(&sentence);
        if sentence_blocks_named_files(&sentence, &plain) {
            return false;
        }
        match edited_files_in_sentence(&sentence, files) {
            Some(edited) => named.extend(edited),
            None => return false,
        }
    }
    !assigned.is_empty()
        && named.len() == assigned.len()
        && assigned.iter().all(|path| named.contains(path))
}

/// The one allowed negative sentence, compared word for word as written so that
/// nothing else, such as another path, can hide in it.
fn confirms_exact_scope(sentence: &[GoalWord<'_>]) -> bool {
    let written = sentence
        .iter()
        .map(|word| word.raw.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    matches!(
        written.strip_suffix('.').unwrap_or(&written),
        "do not change any other file" | "do not change any other files"
    )
}

/// One word of a goal. `quoted` marks words inside a multi-word quotation.
struct GoalWord<'a> {
    raw: &'a str,
    quoted: bool,
}

impl GoalWord<'_> {
    /// The word in lowercase without its trailing punctuation.
    fn plain(&self) -> String {
        self.raw
            .trim_end_matches([',', ';', ':', '.', '!', '?'])
            .to_ascii_lowercase()
    }

    fn ends_with_comma(&self) -> bool {
        self.raw.ends_with(',')
    }

    fn is_path_like(&self) -> bool {
        self.raw
            .split(['`', '\'', '"'])
            .filter_map(|piece| normalize_path_token(piece.trim_end_matches('?')))
            .any(|token| looks_like_repo_relative_path(&token))
    }
}

/// Split a goal at sentence punctuation outside quotations. A line break is an
/// ordinary space. The second result reports whether all quotes closed.
fn goal_sentences(text: &str) -> (Vec<Vec<GoalWord<'_>>>, bool) {
    let mut sentences = vec![Vec::new()];
    let mut open: Option<char> = None;
    for raw in text.split_whitespace() {
        let was_open = open.is_some();
        let mut chars = raw.char_indices();
        while let Some((index, ch)) = chars.next() {
            if ch == '\\' && open == Some('"') {
                chars.next();
                continue;
            }
            match open {
                // An apostrophe within a contraction does not close a single-quoted span.
                Some(quote)
                    if ch == quote
                        && (ch != '\''
                            || !raw[index + 1..]
                                .starts_with(|c: char| c.is_ascii_alphanumeric())) =>
                {
                    open = None;
                }
                None if ch == '`'
                    || (ch == '"' && !raw[..index].ends_with(char::is_alphanumeric))
                    || (ch == '\'' && index == 0) =>
                {
                    open = Some(ch);
                }
                _ => {}
            }
        }
        if let Some(sentence) = sentences.last_mut() {
            sentence.push(GoalWord {
                raw,
                quoted: was_open || open.is_some(),
            });
        }
        if open.is_none() && raw.ends_with(['.', ';', '!', '?']) {
            sentences.push(Vec::new());
        }
    }
    (sentences, open.is_none())
}

/// Lowercase words joined and surrounded by single spaces, for phrase matching.
/// Path-like words are left out: `examples/keep.sh` restricts nothing.
fn plain_goal_words(sentence: &[GoalWord<'_>]) -> String {
    let mut plain = String::from(" ");
    for word in sentence.iter().filter(|word| !word.is_path_like()) {
        let lower = word
            .raw
            .to_ascii_lowercase()
            .replace(['\'', '\u{2018}', '\u{2019}'], "");
        for part in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            if !part.is_empty() {
                plain.push_str(part);
                plain.push(' ');
            }
        }
    }
    plain
}

fn sentence_blocks_named_files(sentence: &[GoalWord<'_>], plain: &str) -> bool {
    sentence.iter().any(|word| {
        let lower = word.raw.to_ascii_lowercase();
        // A question asks for an answer, not an edit.
        lower.contains('?') || lower.contains("n't") || lower.contains("n\u{2019}t")
    }) || NAMED_FILE_GOAL_BLOCKERS
        .iter()
        .any(|blocker| plain.contains(&format!(" {blocker} ")))
        || plain
            .split_whitespace()
            .next()
            .is_some_and(|first| READ_ONLY_REQUESTS.contains(&first))
}

/// The files that one sentence orders to edit: empty when it is an instruction
/// without a path-like word, `None` when it is anything else.
///
/// Accepted forms, after an optional `Please` or `Can you`:
/// `<verb> [the] <files> [<continuation>]`,
/// `<verb> <something> in <files> [<continuation>]`,
/// `Make <files> [more] <adjective> [<continuation>]` and
/// `In <files>, <verb> ...`. No path may follow outside that one file list.
fn edited_files_in_sentence(
    sentence: &[GoalWord<'_>],
    files: &BTreeSet<PathBuf>,
) -> Option<Vec<PathBuf>> {
    let first = sentence.iter().position(GoalWord::is_path_like);
    let mut lead = sentence
        .get(..first.unwrap_or(sentence.len()))?
        .iter()
        .map(|word| {
            if word.quoted {
                String::new()
            } else {
                word.plain()
            }
        })
        .collect::<Vec<_>>();
    let polite = match lead.first().map(String::as_str) {
        Some("please" | "also" | "then") => 1,
        Some("can" | "could" | "would") if lead.get(1).map(String::as_str) == Some("you") => {
            2 + usize::from(lead.get(2).map(String::as_str) == Some("please"))
        }
        _ => 0,
    };
    lead.drain(..polite);
    let Some(first) = first else {
        // `Update: ...` is a heading, so the verb must stand as a plain word.
        let verb = lead.first()?;
        let instructs = (matches!(verb.as_str(), "make" | "use")
            || [FILE_EDIT_VERBS, CONTENT_EDIT_VERBS, INSERT_VERBS]
                .iter()
                .any(|verbs| verbs.contains(&verb.as_str())))
            && sentence.get(polite)?.raw.eq_ignore_ascii_case(verb)
            && !asks_or_informs(verb, lead.get(1..)?)
            && !lead
                .iter()
                .any(|word| FILE_REFERENTS.contains(&word.as_str()));
        return instructs.then(Vec::new);
    };

    // The contiguous file list: `a`, `a and b`, `a, b, and c`.
    let mut edited = Vec::new();
    let mut index = first;
    let end = loop {
        let word = sentence.get(index)?;
        edited.push(edited_file(word, files)?);
        let joined = sentence
            .get(index + 1)
            .is_some_and(|word| matches!(word.raw.to_ascii_lowercase().as_str(), "and" | "&"));
        let next = index + 1 + usize::from(joined);
        let continues = joined || word.ends_with_comma();
        if !continues || !sentence.get(next).is_some_and(GoalWord::is_path_like) {
            break index;
        }
        index = next;
    };
    let last = sentence.get(end)?;
    let rest = sentence.get(end + 1..)?;
    if rest.iter().any(GoalWord::is_path_like) {
        return None;
    }
    let rest = rest.iter().map(GoalWord::plain).collect::<Vec<_>>();
    let has_prose = edited.iter().any(|path| is_prose_target(path));

    if lead == ["in"] {
        let (verb, object) = rest.split_first()?;
        let verb = verb.as_str();
        let ordered = last.ends_with_comma()
            && is_edit_verb(verb)
            && !asks_or_informs(verb, object)
            && (!has_prose
                || edits_document(verb, |parts| {
                    object.iter().any(|word| parts.contains(&word.as_str()))
                }));
        return ordered.then_some(edited);
    }
    let (verb, between) = lead.split_first()?;
    let verb = verb.as_str();
    let directly_named = between
        .iter()
        .all(|word| matches!(word.as_str(), "the" | "file" | "files" | "script" | "both"));
    if verb == "make" {
        // `quieter`, or `more robust`, and then the usual end of the request.
        let words = 1 + usize::from(matches!(
            rest.first().map(String::as_str),
            Some("more" | "less")
        ));
        return (directly_named && rest.len() >= words && continues_edit(rest.get(words..)?))
            .then_some(edited);
    }
    // `Update <file>: append ...` spells the edit out after the colon.
    let spelled_out =
        last.raw.ends_with(':') && rest.first().is_some_and(|word| is_edit_verb(word));
    if !spelled_out && !continues_edit(&rest) {
        return None;
    }
    if directly_named {
        return FILE_EDIT_VERBS.contains(&verb).then_some(edited);
    }
    let (preposition, object) = between.split_last()?;
    let preposition = preposition.as_str();
    let located = if INSERT_VERBS.contains(&verb) {
        matches!(preposition, "to" | "in" | "into")
    } else if REMOVE_VERBS.contains(&verb) {
        matches!(preposition, "from" | "in")
    } else {
        preposition == "in"
            && (FILE_EDIT_VERBS.contains(&verb) || CONTENT_EDIT_VERBS.contains(&verb))
    };
    (located
        && !object.is_empty()
        && !asks_or_informs(verb, object)
        && (!has_prose
            || edits_document(verb, |parts| {
                object
                    .last()
                    .is_some_and(|word| parts.contains(&word.as_str()))
            }))
        && !object
            .iter()
            .map(String::as_str)
            .any(|word| FILE_RELATIONS.contains(&word) || SOURCE_WORDS.contains(&word)))
    .then_some(edited)
}

fn is_edit_verb(verb: &str) -> bool {
    [
        FILE_EDIT_VERBS,
        CONTENT_EDIT_VERBS,
        INSERT_VERBS,
        REMOVE_VERBS,
    ]
    .iter()
    .any(|verbs| verbs.contains(&verb))
}

/// Whether nothing follows the file list, or only words that say how to edit it.
/// Anything else can be a new clause whose subject is the last listed file.
fn continues_edit(rest: &[String]) -> bool {
    let word = |index: usize| rest.get(index).map(String::as_str);
    match word(0) {
        None => true,
        Some("to" | "with") => rest.len() > 1,
        Some("so") => word(1) == Some("that") && rest.len() > 2,
        Some("for") => rest.len() > 1 && word(1) != Some("example"),
        Some(_) => false,
    }
}

/// `Update me on ...`, `Correct me if ...` or `Update the team about ...`.
fn asks_or_informs(verb: &str, object: &[String]) -> bool {
    object
        .first()
        .is_some_and(|word| QUESTION_OBJECTS.contains(&word.as_str()))
        || (verb == "update"
            && object
                .iter()
                .any(|word| matches!(word.as_str(), "on" | "about")))
}

/// Whether an edit located inside a prose document changes the document itself.
/// `Implement the plan in PLAN.md` or `Fix the issues in review.md` only cite it.
fn edits_document(verb: &str, names_part: impl Fn(&[&str]) -> bool) -> bool {
    INSERT_VERBS.contains(&verb)
        || REMOVE_VERBS.contains(&verb)
        || matches!(verb, "document" | "replace")
        || (FILE_EDIT_VERBS.contains(&verb) && names_part(DOCUMENT_PARTS))
}

fn is_prose_target(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            ["md", "markdown", "txt", "rst", "adoc", "org"]
                .iter()
                .any(|prose| extension.eq_ignore_ascii_case(prose))
        })
}

/// The tracked file named by one complete word, optionally in matching quotes.
fn edited_file(word: &GoalWord<'_>, files: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    if word.quoted {
        return None;
    }
    let mut token = word.raw.trim_end_matches([',', ';', ':', '!', '?']);
    for quote in ['`', '\'', '"'] {
        let sentence_end = token.strip_suffix('.').unwrap_or(token);
        if let Some(inner) = sentence_end
            .strip_prefix(quote)
            .and_then(|inner| inner.strip_suffix(quote))
        {
            token = inner;
            break;
        }
    }
    if token.contains(['`', '\'', '"', '(', ')']) {
        return None;
    }
    let token =
        normalize_plain_path_token(token).filter(|token| looks_like_repo_relative_path(token))?;
    unique_named_file(&token, files)
}

fn unique_named_file(token: &str, files: &BTreeSet<PathBuf>) -> Option<PathBuf> {
    if token.ends_with('/')
        || token.contains(['*', '?', '[', ']', '{', '}', '\\'])
        || token.split('/').any(|part| part == "..")
    {
        return None;
    }
    let path = normalize_repo_relative_path(token).ok()?;
    if path.as_os_str().is_empty() || is_excluded_planning_path(&path) {
        return None;
    }
    if path.components().count() > 1 {
        return files.contains(&path).then_some(path);
    }
    let mut matching = files
        .iter()
        .filter(|file| file.file_name() == path.file_name());
    let file = matching.next()?;
    matching.next().is_none().then(|| file.clone())
}

fn resolve_path_token(
    token: &str,
    files: &BTreeSet<PathBuf>,
    declared_scope: bool,
    notes: &mut Vec<String>,
) -> BTreeSet<PathBuf> {
    if token.contains(['*', '?', '[', ']', '{', '}', '\\'])
        || token.split('/').any(|part| part == "..")
    {
        return BTreeSet::new();
    }
    let Ok(path) = normalize_repo_relative_path(token) else {
        return BTreeSet::new();
    };
    if path.as_os_str().is_empty() || is_excluded_planning_path(&path) {
        return BTreeSet::new();
    }

    if !token.ends_with('/') {
        if files.contains(&path) {
            return BTreeSet::from([path]);
        }
        let mut matches = files
            .iter()
            .filter(|file| file.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
            .cloned()
            .collect::<BTreeSet<_>>();
        if matches.is_empty() && path.components().count() == 1 {
            matches.extend(
                files
                    .iter()
                    .filter(|file| file.file_name() == path.file_name())
                    .cloned(),
            );
            if matches.is_empty() {
                matches.extend(
                    files
                        .iter()
                        .filter(|file| {
                            file.file_name()
                                .is_some_and(|name| name.eq_ignore_ascii_case(path.as_os_str()))
                        })
                        .cloned(),
                );
            }
        }
        if matches.len() == 1 {
            return matches;
        }
        if matches.len() > 1 {
            notes.push(format!(
                "named path '{token}' is ambiguous across {} inventoried files; name a more specific repository-relative path",
                matches.len()
            ));
            return BTreeSet::new();
        }
    }

    let descendants = files
        .range(path.clone()..)
        .take_while(|file| file.starts_with(&path))
        .filter(|file| *file != &path);
    if declared_scope {
        return descendants.cloned().collect();
    }
    let resolved = descendants
        .take(MAX_NAMED_PATH_EXPANSION + 1)
        .cloned()
        .collect::<BTreeSet<_>>();
    if !resolved.is_empty() && is_overbroad_prefix(&path) {
        notes.push(format!(
            "named directory '{token}' is overbroad in prose; use a Scope: declaration or name a more specific repository-relative path"
        ));
    } else if resolved.len() > MAX_NAMED_PATH_EXPANSION {
        notes.push(format!(
            "named directory '{token}' exceeds the {MAX_NAMED_PATH_EXPANSION}-file expansion limit; use a Scope: declaration or name a more specific repository-relative path"
        ));
    } else {
        return resolved;
    }
    BTreeSet::new()
}

fn resolve_named_repo_file(repo: &Path, relative: &Path) -> Option<PathBuf> {
    let normalized = normalize_repo_relative_path(relative).ok()?;
    if normalized.as_os_str().is_empty() || is_excluded_planning_path(&normalized) {
        return None;
    }
    let metadata = fs::symlink_metadata(repo.join(&normalized)).ok()?;
    metadata.is_file().then_some(normalized)
}

fn is_excluded_planning_path(path: &Path) -> bool {
    is_runtime_path(path)
        || path.starts_with(".git")
        || path
            .components()
            .any(|component| component.as_os_str() == ".git")
}

fn is_overbroad_prefix(path: &Path) -> bool {
    if path.components().count() != 1 {
        return false;
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.starts_with('.')
        || matches!(
            name,
            "src" | "docs" | "scripts" | "tests" | "test" | "target" | "bin" | "lib"
        )
}

fn extract_path_like_tokens(text: &str) -> Vec<String> {
    extract_path_tokens(text, None)
}

fn resolves_named_file(token: &str, files: &BTreeSet<PathBuf>) -> bool {
    // Planning prefers an exact root path even when the basename is ambiguous.
    (!token.ends_with('/')
        && normalize_repo_relative_path(token)
            .is_ok_and(|path| files.contains(&path) && !is_excluded_planning_path(&path)))
        || unique_named_file(token, files).is_some()
}

fn extract_path_tokens(text: &str, files: Option<&BTreeSet<PathBuf>>) -> Vec<String> {
    const FILE_PARTICLES: [char; 3] = ['に', 'へ', 'の'];
    let mut tokens = BTreeSet::new();
    let mut previous_resolved_file = false;
    let mut after_file_particle = false;
    let mut consider = |start: usize, end: usize, quoted: bool| {
        if start == end {
            return;
        }
        let was_file = std::mem::take(&mut previous_resolved_file);
        let mut follows_file_particle = std::mem::take(&mut after_file_particle);
        let mut insert =
            |raw: &str, quoted: bool, japanese_suffix: Option<&str>, after_file_particle: bool| {
                if let Some(token) = normalize_path_token(raw) {
                    let token_start =
                        japanese_suffix.map_or(start, |suffix| end - raw.len() - suffix.len());
                    if credible_path_token(
                        &text[..token_start],
                        raw,
                        &token,
                        quoted,
                        files,
                        japanese_suffix,
                        after_file_particle,
                    ) {
                        let resolved =
                            files.is_some_and(|files| resolves_named_file(&token, files));
                        tokens.insert(token);
                        return resolved;
                    }
                }
                false
            };
        let raw = &text[start..end];
        if let Some((label, destination)) = raw
            .trim_end_matches(['.', ',', ';', ':', '!', '?'])
            .strip_suffix(')')
            .and_then(|link| link.split_once("]("))
        {
            insert(label, quoted, None, false);
            previous_resolved_file = insert(destination, true, None, false);
        } else if quoted || raw.is_ascii() {
            previous_resolved_file = insert(raw, quoted, None, follows_file_particle);
        } else if let Some(token) = normalize_path_token(raw)
            .filter(|token| files.is_some_and(|files| files.contains(Path::new(token))))
        {
            tokens.insert(token);
            previous_resolved_file = true;
        } else {
            let mut raw = raw;
            if let Some(tail) = raw.strip_prefix(FILE_PARTICLES).filter(|_| was_file) {
                raw = tail;
                follows_file_particle = true;
            }
            for (piece, suffix) in unicode_path_pieces(raw, files) {
                let resolved = insert(piece, false, Some(suffix), follows_file_particle);
                follows_file_particle = resolved && suffix.starts_with(FILE_PARTICLES);
                previous_resolved_file = resolved && suffix.is_empty();
            }
            after_file_particle = follows_file_particle;
        }
    };
    let mut start = 0;
    let mut quote = None;
    for (index, ch) in text.char_indices() {
        match quote {
            Some(q) if ch == q => {
                consider(start, index, true);
                start = index + ch.len_utf8();
                quote = None;
            }
            Some(_) => {}
            None if matches!(ch, '`' | '"' | '‘')
                || (matches!(ch, '\'' | '’') && !is_goal_apostrophe(text, index, ch)) =>
            {
                consider(start, index, false);
                start = index + ch.len_utf8();
                quote = Some(if ch == '‘' { '’' } else { ch });
            }
            None if ch.is_whitespace()
                || matches!(
                    ch,
                    '、' | '。'
                        | '，'
                        | '．'
                        | '（'
                        | '）'
                        | '「'
                        | '」'
                        | '『'
                        | '』'
                        | '【'
                        | '】'
                        | '：'
                        | '；'
                ) =>
            {
                consider(start, index, false);
                start = index + ch.len_utf8();
            }
            None => {}
        }
    }
    consider(start, text.len(), false);
    tokens.into_iter().collect()
}

const JAPANESE_PATH_PARTICLES: &[&str] = &[
    "から", "まで", "より", "は", "が", "を", "に", "で", "へ", "と", "の", "も", "や",
];

fn japanese_path_suffix(rest: &str) -> Option<&str> {
    [
        "でしょう",
        "でした",
        "です",
        "ました",
        "ません",
        "ます",
        "など",
    ]
    .iter()
    .chain(JAPANESE_PATH_PARTICLES)
    .find_map(|suffix| rest.strip_prefix(suffix))
}

fn japanese_create_verb(text: &str) -> bool {
    text.starts_with("作成") || text.starts_with("追加")
}

fn ends_before_japanese_suffix(token: &str, suffix: &str) -> bool {
    // Other particles after a slash can start a path component.
    let object_suffix = suffix
        .strip_prefix('を')
        .filter(|tail| !tail.trim_end_matches('.').contains(['/', '.']));
    if token.ends_with('/') {
        return object_suffix.is_some();
    }
    Path::new(token)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(is_known_file_extension)
        || (token.contains('/') && object_suffix.is_some_and(japanese_create_verb))
}

fn unicode_inventory_match(raw: &str, files: &BTreeSet<PathBuf>) -> Option<usize> {
    // Match only from the start of the current piece, preferring the longest name.
    std::iter::once(raw.len())
        .chain(raw.char_indices().rev().map(|(end, _)| end))
        .find(|&end| {
            let tail = if end == raw.len() {
                ""
            } else if let Some(tail) = japanese_path_suffix(&raw[end..]) {
                tail
            } else {
                return false;
            };
            let Some(token) = normalize_path_token(&raw[..end]) else {
                return false;
            };
            let boundary = end == raw.len()
                || ends_before_japanese_suffix(&token, &raw[end..])
                || (!token.ends_with('/') && !tail.trim_end_matches('.').contains(['/', '.']));
            let path = Path::new(&token);
            boundary
                && ((!token.ends_with('/') && files.contains(path))
                    || (token.contains('/')
                        && files
                            .range(path.to_path_buf()..)
                            .take_while(|file| file.starts_with(path))
                            .any(|file| file != path)))
        })
}

fn unicode_path_start(raw: &str) -> &str {
    // Attached prose such as 対象はsrc/a.rs can end at the transition to an
    // ASCII directory component. Keep Unicode stems and directory components whole.
    let Some(start) = raw.find(|ch: char| ch.is_ascii()) else {
        return raw;
    };
    let (prefix, tail) = raw.split_at(start);
    if JAPANESE_PATH_PARTICLES
        .iter()
        .any(|particle| prefix.ends_with(particle))
        && tail.split_once('/').is_some_and(|(directory, _)| {
            !directory.is_empty()
                && directory
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
    {
        return tail;
    }
    raw
}

fn unicode_path_pieces<'a>(
    mut rest: &'a str,
    files: Option<&BTreeSet<PathBuf>>,
) -> Vec<(&'a str, &'a str)> {
    let mut pieces = Vec::new();
    while !rest.is_empty() {
        let inventory_end = |raw| files.and_then(|files| unicode_inventory_match(raw, files));
        let end = if let Some(end) = inventory_end(rest) {
            end
        } else {
            let path = unicode_path_start(rest);
            let matched = (path.len() != rest.len())
                .then(|| inventory_end(path))
                .flatten();
            rest = path;
            matched
                .or_else(|| {
                    rest.char_indices().find_map(|(end, _)| {
                        let suffix = &rest[end..];
                        japanese_path_suffix(suffix)?;
                        normalize_path_token(&rest[..end])
                            .is_some_and(|token| ends_before_japanese_suffix(&token, suffix))
                            .then_some(end)
                    })
                })
                .unwrap_or(rest.len())
        };
        let (path, suffix) = rest.split_at(end);
        pieces.push((path, suffix));
        rest = japanese_path_suffix(suffix).unwrap_or(suffix);
    }
    pieces
}

fn is_goal_apostrophe(text: &str, index: usize, ch: char) -> bool {
    text[..index]
        .chars()
        .next_back()
        .is_some_and(|prev| prev.is_alphanumeric() || matches!(prev, '`' | '*' | ')' | ']'))
        || text[index + ch.len_utf8()..]
            .strip_prefix(['s', 'S'])
            .is_some_and(|tail| {
                !tail.starts_with(|next: char| next.is_alphanumeric() || next == '_')
            })
}

fn credible_path_token(
    before: &str,
    raw: &str,
    token: &str,
    quoted: bool,
    files: Option<&BTreeSet<PathBuf>>,
    japanese_suffix: Option<&str>,
    after_file_particle: bool,
) -> bool {
    let path_like = looks_like_repo_relative_path(token);
    let path = Path::new(token);
    if path.is_absolute() || token.contains("://") {
        return false;
    }
    let relative = raw.trim_start_matches(['(', '[', '*']).starts_with("./");
    if relative || token.starts_with("../") {
        return true;
    }
    let Some(files) = files else {
        return path_like;
    };

    if token.contains(['(', ')'])
        || raw
            .trim_end_matches(['.', ',', ';', ':', '!', '?'])
            .ends_with("()")
    {
        return false;
    }
    if japanese_suffix.is_some() && files.contains(path) {
        return true;
    }
    const JS_FRAMEWORK_NAMES: &[&str] = &[
        "Node.js",
        "Next.js",
        "Vue.js",
        "Nuxt.js",
        "React.js",
        "Express.js",
        "Three.js",
        "D3.js",
        "Deno.js",
        "Bun.js",
    ];
    if JS_FRAMEWORK_NAMES.contains(&token) {
        return files.iter().any(|file| {
            file.file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(token))
        });
    }
    if path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(is_known_file_extension)
    {
        return true;
    }
    if !path_like {
        // Ordinary prose needs an exact uppercase filename or explicit quoting.
        let uppercase = token.bytes().any(|byte| byte.is_ascii_uppercase())
            && !token.bytes().any(|byte| byte.is_ascii_lowercase());
        return (quoted || uppercase)
            && files.iter().any(|file| {
                file.file_name().is_some_and(|name| {
                    name == token || (quoted && name.eq_ignore_ascii_case(token))
                })
            });
    }
    if let Some((prefix, _)) = token.split_once('/') {
        const REPO_DIRECTORIES: &[&str] = &[
            "src",
            "tests",
            "docs",
            "scripts",
            "schemas",
            "bin",
            "lib",
            "pkg",
            "cmd",
            "app",
            "apps",
            "packages",
            "config",
            "configs",
            "assets",
            "examples",
            "benches",
            "crates",
            "tools",
            "internal",
            "web",
            "ui",
            "api",
            "core",
            "account-manager",
        ];
        if japanese_suffix.is_some() && REPO_DIRECTORIES.contains(&prefix) {
            return true;
        }
        let prefix = Path::new(prefix);
        if files
            .range(prefix.to_path_buf()..)
            .take_while(|file| file.starts_with(prefix))
            .any(|file| file.as_path() != prefix)
        {
            return true;
        }
    }
    if files.iter().any(|file| {
        if token.contains('/') {
            file.as_os_str().eq_ignore_ascii_case(token)
        } else {
            file.file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(token))
        }
    }) {
        return true;
    }
    let before = before.trim_end_matches(['`', '\'', '"', '‘', '’', '[', '*', '(']);
    let mut preceding = before.split_whitespace().rev().map(str::to_ascii_lowercase);
    let last = preceding.find(|word| !matches!(word.as_str(), "named" | "called" | "at" | "the"));
    // A create verb alone is weak evidence for slash text attached to a file.
    if !after_file_particle
        && token.contains('/')
        && japanese_suffix.is_some_and(|suffix| {
            last.as_deref() == Some("add")
                || ["作成", "追加"]
                    .iter()
                    .any(|verb| before.trim_end().ends_with(verb))
                || suffix.strip_prefix('を').is_some_and(japanese_create_verb)
        })
    {
        return true;
    }
    match last.as_deref() {
        Some("create") => true,
        Some("file" | "path" | "directory") => preceding
            .find(|word| !matches!(word.as_str(), "a" | "an" | "the" | "new"))
            .is_some_and(|word| {
                matches!(word.as_str(), "create" | "add")
                    || FILE_EDIT_VERBS.contains(&word.as_str())
            }),
        Some("edit") => quoted && path.extension().is_some(),
        _ => false,
    }
}

fn is_known_file_extension(extension: &str) -> bool {
    [
        "adoc", "c", "cc", "cfg", "cjs", "conf", "cpp", "cs", "css", "env", "go", "h", "hpp",
        "html", "ini", "java", "js", "json", "jsonl", "jsx", "kt", "lock", "lua", "markdown", "md",
        "mjs", "nix", "org", "pdf", "php", "png", "ps1", "py", "rb", "rs", "rst", "sh", "sql",
        "svg", "swift", "toml", "ts", "tsx", "txt", "vue", "xml", "yaml", "yml",
    ]
    .iter()
    .any(|known| extension.eq_ignore_ascii_case(known))
}

fn normalize_path_token(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(['(', ')', ',', ';', ':', '!', '?', '"', '`']);
    let trimmed = trimmed
        .strip_suffix('.')
        .filter(|stem| !stem.ends_with('.'))
        .unwrap_or(trimmed);
    let trimmed = trimmed.trim_matches(['[', ']', '"', '`']);
    let trimmed = trimmed
        .strip_suffix("'s")
        .or_else(|| trimmed.strip_suffix("’s"))
        .unwrap_or(trimmed);
    let trimmed = ["**", "*"]
        .into_iter()
        .find_map(|wrapper| trimmed.strip_prefix(wrapper)?.strip_suffix(wrapper))
        .unwrap_or(trimmed);
    let trimmed = trimmed.split_once('#').map_or(trimmed, |(path, anchor)| {
        if anchor.split('-').all(|line| {
            line.strip_prefix('L').is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit())
            })
        }) {
            path
        } else {
            trimmed
        }
    });
    let mut location = trimmed;
    for index in 0..2 {
        let Some((path, coordinate)) = location.rsplit_once(':') else {
            break;
        };
        let is_number =
            |digits: &str| !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit());
        let valid = if index == 0 {
            coordinate.split_once('-').map_or_else(
                || is_number(coordinate),
                |(start, end)| is_number(start) && is_number(end),
            )
        } else {
            is_number(coordinate)
        };
        if !valid {
            break;
        }
        location = path;
    }
    normalize_plain_path_token(location)
}

fn normalize_plain_path_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | ':' | ')' | '(' | '[' | ']' | '{' | '}' | '!' | '?'
        )
    });
    if trimmed.is_empty() {
        return None;
    }
    let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let trimmed = match trimmed.strip_suffix('.') {
        Some(stripped) if !stripped.ends_with('.') && looks_like_repo_relative_path(stripped) => {
            stripped
        }
        _ => trimmed,
    };
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn looks_like_repo_relative_path(token: &str) -> bool {
    if token.is_empty() || token == "." || token == ".." || token.contains("://") {
        return false;
    }
    let path = Path::new(token);
    if path.is_absolute() {
        return false;
    }
    if token.contains('/') || token.starts_with('.') {
        return true;
    }
    let extension = path.extension();
    let Some(extension) = extension.filter(|extension| !extension.is_empty()) else {
        return false;
    };
    if extension
        .to_string_lossy()
        .chars()
        .all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let stem = path.file_stem().unwrap_or_default();
    !(stem.to_string_lossy().chars().count() == 1
        && extension.to_string_lossy().chars().count() == 1)
}

fn propose_non_rust_identifier_paths(
    normalized_text: &str,
    files: &[PathBuf],
    proposed: &mut BTreeSet<PathBuf>,
) {
    for file in files {
        if is_rust_source_path(file) {
            continue;
        }
        if distinctive_non_rust_path_matches(normalized_text, file) {
            proposed.insert(file.clone());
        }
    }
}

fn distinctive_non_rust_path_matches(normalized_text: &str, path: &Path) -> bool {
    if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) {
        if !is_generic_file_stem(stem) && identifier_matches_text(normalized_text, stem) {
            return true;
        }
    }
    path.parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            !is_generic_dir_name(name) && identifier_matches_text(normalized_text, name)
        })
}

fn is_generic_file_stem(stem: &str) -> bool {
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "skill"
            | "readme"
            | "license"
            | "changelog"
            | "contributing"
            | "makefile"
            | "dockerfile"
            | "index"
            | "config"
            | "script"
            | "test"
            | "spec"
            | "doc"
            | "docs"
            | "mod"
            | "lib"
            | "main"
            | "package"
            | "cargo"
    )
}

fn is_generic_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "src"
            | "docs"
            | "scripts"
            | "script"
            | "skills"
            | "skill"
            | "agents"
            | ".agents"
            | ".agent"
            | "bin"
            | "lib"
            | "test"
            | "tests"
            | "spec"
            | "config"
    )
}

fn is_rust_source_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
}

fn is_markdown_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
}

fn is_conventional_documentation_path(path: &Path) -> bool {
    path.starts_with("docs")
        || path.starts_with(".agents/docs")
        || (path.components().count() == 1 && is_markdown_path(path))
}

fn contains_phrase(text: &str, phrase: &str) -> bool {
    let phrase = normalize_text(phrase);
    text.split_whitespace()
        .collect::<Vec<_>>()
        .windows(phrase.split_whitespace().count())
        .any(|window| window.join(" ") == phrase)
}

fn normalize_text(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ch.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect::<String>()
}

#[derive(Debug, PartialEq, Eq)]
struct RepositoryFileInventory {
    files: Vec<PathBuf>,
    nested_repository_boundaries: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct GitInventorySnapshot {
    visible_paths: BTreeSet<PathBuf>,
    descriptor_entries: Vec<BoundedTreeEntry>,
    nested_repository_boundaries: Vec<PathBuf>,
}

#[cfg(test)]
fn collect_repo_files(repo: &Path) -> Result<Vec<PathBuf>> {
    Ok(collect_repo_file_inventory(repo)?.files)
}

fn collect_repo_file_inventory(repo: &Path) -> Result<RepositoryFileInventory> {
    #[cfg(test)]
    if USE_INDEX_INVENTORY.with(std::cell::Cell::get) {
        return index_inventory_for_test(repo);
    }
    let mut deadline = Instant::now()
        .checked_add(repository_inventory_max_duration())
        .context("repository inventory deadline overflowed")?;
    let binding = crate::worktree::RepositoryBindingGuard::bind(repo)?;
    let first = collect_git_inventory_snapshot(&binding, &mut deadline)?;
    let second = collect_git_inventory_snapshot(&binding, &mut deadline)?;
    let stable = if first == second {
        second
    } else {
        let retry = collect_git_inventory_snapshot(&binding, &mut deadline)?;
        if second != retry {
            anyhow::bail!("repository inventory changed across its bounded retry");
        }
        retry
    };
    binding.verify()?;
    remaining_inventory_time(deadline, "after repository inventory")?;
    let visible = stable.visible_paths;
    let mut files = stable
        .descriptor_entries
        .into_iter()
        .filter(|entry| {
            entry.kind == BoundedTreeEntryKind::RegularFile
                && visible.contains(&entry.relative_path)
        })
        .map(|entry| entry.relative_path)
        .collect::<Vec<_>>();
    files.sort();
    files.dedup();
    Ok(RepositoryFileInventory {
        files,
        nested_repository_boundaries: stable.nested_repository_boundaries,
    })
}

#[cfg(test)]
thread_local! {
    static USE_INDEX_INVENTORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `body` with the inventory read from the Git index, for tests whose
/// subject is not the contained inventory process.
#[cfg(test)]
pub(crate) fn with_index_inventory_for_test<T>(body: impl FnOnce() -> T) -> T {
    let previous = USE_INDEX_INVENTORY.with(|cell| cell.replace(true));
    let result = body();
    USE_INDEX_INVENTORY.with(|cell| cell.set(previous));
    result
}

#[cfg(test)]
fn index_inventory_for_test(repo: &Path) -> Result<RepositoryFileInventory> {
    let mut files = git2::Repository::open(repo)?
        .index()?
        .iter()
        .filter_map(|entry| String::from_utf8(entry.path).ok().map(PathBuf::from))
        .filter(|path| {
            !is_runtime_path(path)
                && fs::symlink_metadata(repo.join(path)).is_ok_and(|metadata| metadata.is_file())
        })
        .collect::<Vec<_>>();
    files.sort();
    Ok(RepositoryFileInventory {
        files,
        nested_repository_boundaries: Vec::new(),
    })
}

#[cfg(not(test))]
fn repository_inventory_max_duration() -> Duration {
    REPOSITORY_INVENTORY_MAX_DURATION
}

#[cfg(test)]
fn repository_inventory_max_duration() -> Duration {
    REPOSITORY_INVENTORY_DURATION_OVERRIDE
        .with(|override_duration| override_duration.get())
        .unwrap_or(REPOSITORY_INVENTORY_MAX_DURATION)
}

#[cfg(test)]
thread_local! {
    static REPOSITORY_INVENTORY_DURATION_OVERRIDE: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

fn collect_git_inventory_snapshot(
    binding: &crate::worktree::RepositoryBindingGuard,
    deadline: &mut Instant,
) -> Result<GitInventorySnapshot> {
    let (visible, process_queue_wait, cleanup_elapsed) =
        crate::worktree::bounded_repository_visible_paths_bound_with_process_wait(
            binding,
            REPOSITORY_INVENTORY_MAX_ENTRIES,
            REPOSITORY_INVENTORY_MAX_TOTAL_PATH_BYTES,
            remaining_inventory_time(*deadline, "before bounded Git inventory")?,
        )?;
    // Queue wait and final cleanup run outside the status execution budget.
    // Exclude their measured durations once per snapshot from the inventory
    // deadline too, preserving time for subsequent snapshots and descriptor work.
    extend_inventory_deadline(
        deadline,
        process_queue_wait,
        "bounded Git inventory queue wait",
    )?;
    extend_inventory_deadline(
        deadline,
        cleanup_elapsed,
        "bounded Git inventory final cleanup",
    )?;
    let visible_paths = visible.into_iter().collect::<BTreeSet<_>>();
    let inventory = collect_descriptor_inventory(binding.worktree_binding(), *deadline)?;
    binding.verify()?;
    Ok(GitInventorySnapshot {
        visible_paths,
        descriptor_entries: inventory.entries,
        nested_repository_boundaries: inventory.nested_repository_boundaries,
    })
}

fn extend_inventory_deadline(
    deadline: &mut Instant,
    duration: Duration,
    phase: &str,
) -> Result<()> {
    if duration.is_zero() {
        return Ok(());
    }
    *deadline = deadline.checked_add(duration).with_context(|| {
        format!("repository inventory deadline overflowed while excluding {phase}")
    })?;
    Ok(())
}

fn collect_descriptor_inventory(
    binding: &DirectoryBindingGuard,
    deadline: Instant,
) -> Result<crate::safe_state::BoundedTreeWalkResult> {
    BoundedTreeWalker::walk_bound_with_options_detailed(
        binding,
        BoundedTreeWalkLimits {
            max_depth: REPOSITORY_INVENTORY_MAX_DEPTH,
            max_entries: REPOSITORY_INVENTORY_MAX_ENTRIES,
            max_path_bytes: REPOSITORY_INVENTORY_MAX_PATH_BYTES,
            max_total_path_bytes: REPOSITORY_INVENTORY_MAX_TOTAL_PATH_BYTES,
            max_duration: remaining_inventory_time(deadline, "before descriptor inventory")?,
            same_device: true,
        },
        BoundedTreeWalkOptions {
            stop_at_nested_repositories: true,
        },
        |entry| {
            let path = &entry.relative_path;
            if is_runtime_path(path) {
                return Ok(BoundedTreeWalkAction::Skip);
            }
            Ok(match entry.kind {
                BoundedTreeEntryKind::Directory => {
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("");
                    if should_skip_dir(name) {
                        BoundedTreeWalkAction::Skip
                    } else {
                        BoundedTreeWalkAction::RecordAndDescend
                    }
                }
                BoundedTreeEntryKind::RegularFile if entry.is_safe_regular_file() => {
                    BoundedTreeWalkAction::Record
                }
                BoundedTreeEntryKind::RegularFile
                | BoundedTreeEntryKind::Symlink
                | BoundedTreeEntryKind::Special => BoundedTreeWalkAction::Skip,
            })
        },
    )
}

fn remaining_inventory_time(deadline: Instant, phase: &str) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .with_context(|| format!("repository inventory exceeded its total time limit {phase}"))
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | ".mars" | ".mars-cache" | ".maco" | ".maco-cache" | "target"
    )
}

fn is_runtime_path(path: &Path) -> bool {
    path.starts_with(".mars")
        || path.starts_with(".mars-cache")
        || path.starts_with(".maco")
        || path.starts_with(".maco-cache")
        || path.starts_with("target")
        || path.starts_with(".agent/temp")
        || path.starts_with(".agent/storage")
        || path.starts_with(".agents/temp")
        || path.starts_with(".agents/storage")
        || path.starts_with(".agents/live")
}

fn collapse_covered_paths(paths: BTreeSet<PathBuf>) -> Vec<PathBuf> {
    let mut collapsed: Vec<PathBuf> = Vec::new();
    for path in paths {
        if collapsed.iter().any(|existing| path.starts_with(existing)) {
            continue;
        }
        collapsed.retain(|existing| !existing.starts_with(&path));
        collapsed.push(path);
    }
    collapsed
}

/// Read an explicitly authored two-wave plan from a goal document. Ordinary
/// prose follows repository decomposition without introducing a serial wave.
pub(crate) fn contract_first_goal_document(spec: &str) -> Result<Option<serde_json::Value>> {
    const START: &str = "```mars-contract-first";
    let mut lines = spec.lines();
    if lines.by_ref().all(|line| line.trim() != START) {
        return Ok(None);
    }
    let mut block = String::new();
    for line in lines.by_ref() {
        if line.trim() == "```" {
            let value: serde_json::Value = serde_json::from_str(&block)
                .context("invalid JSON in mars-contract-first goal section")?;
            if !value.is_object() || value.get("contract_first").is_none() {
                bail!("mars-contract-first goal section requires a contract_first plan object");
            }
            if lines.any(|line| line.trim() == START) {
                bail!("goal document contains multiple mars-contract-first sections");
            }
            return Ok(Some(value));
        }
        block.push_str(line);
        block.push('\n');
    }
    bail!("mars-contract-first goal section is missing its closing fence")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::{FakeOutcome, FakeProvider, ProviderError};
    use std::fs;

    #[test]
    fn goal_rejects_hidden_edit_clauses_and_unclosed_quotes() {
        let assigned = [PathBuf::from("src/a.rs")];
        let files = assigned.iter().cloned().collect();
        for text in [
            r"Update src/a.rs to reject `\`. Delete the tests.",
            r#"Update src/a.rs to print the 5" label. Delete the tests."#,
            "Update src/a.rs to print `hello.",
            "Update src/a.rs to print \"hello.",
            "Update src/a.rs to print 'hello.",
        ] {
            assert!(
                !goal_explicitly_names_files(text, &files, &assigned),
                "{text}"
            );
        }
        assert!(goal_explicitly_names_files(
            r#"Update src/a.rs to print the 5" label."#,
            &files,
            &assigned,
        ));
    }

    #[test]
    fn ambiguous_root_filename_resolves_for_planning_but_is_not_explicit() {
        let root = PathBuf::from("README.md");
        let files = BTreeSet::from([root.clone(), PathBuf::from("docs/README.md")]);
        let goal = "Update README.md";
        assert!(!goal_explicitly_names_files(
            goal,
            &files,
            std::slice::from_ref(&root),
        ));
        let named = match_named_paths_in_text(goal, &files);
        assert_eq!(named.resolved, BTreeSet::from([root]));
        assert!(named.unresolved.is_empty());
    }

    #[test]
    fn goal_names_files_only_by_exact_or_unique_unexcluded_tokens() {
        let files = [
            "README.md",
            "docs/README.md",
            "docs/example.toml",
            "examples/example.toml",
            "docs/guide.md",
            "examples/keep.sh",
            "scripts/deploy.sh",
            "tools/report.py",
        ]
        .map(PathBuf::from)
        .into_iter()
        .collect::<BTreeSet<_>>();
        let names = |text: &str, assigned: &[&str]| {
            let assigned = assigned.iter().map(PathBuf::from).collect::<Vec<_>>();
            goal_explicitly_names_files(text, &files, &assigned)
        };
        for (text, assigned) in [
            (
                "Make scripts/deploy.sh quieter.",
                &["scripts/deploy.sh"][..],
            ),
            ("Make `scripts/deploy.sh` quieter!", &["scripts/deploy.sh"]),
            ("Can you fix deploy.sh", &["scripts/deploy.sh"]),
            (
                "Update `foo`-based logic in scripts/deploy.sh. Do not change any other file.",
                &["scripts/deploy.sh"],
            ),
            (
                r#"Update "foo\" bar"-based logic in scripts/deploy.sh."#,
                &["scripts/deploy.sh"],
            ),
            (
                "Make scripts/deploy.sh more robust so that retries work.",
                &["scripts/deploy.sh"],
            ),
            (
                "Update scripts/deploy.sh for the new host.",
                &["scripts/deploy.sh"],
            ),
            (
                "Update docs/guide.md: append one line: Hello.",
                &["docs/guide.md"],
            ),
            ("Fix the typos in docs/guide.md.", &["docs/guide.md"]),
            (
                "Fix the parser in tools/report.py. Add a clear error message.",
                &["tools/report.py"],
            ),
            (
                "Update tools/report.py and scripts/deploy.sh. Do not change any other files.",
                &["tools/report.py", "scripts/deploy.sh"],
            ),
            (
                "Update docs/guide.md and tools/report.py.",
                &["tools/report.py", "docs/guide.md"],
            ),
            ("Fix the bug in tools/report.py.", &["tools/report.py"]),
            (
                "Fix guide.md and docs/README.md",
                &["docs/README.md", "docs/guide.md"],
            ),
            (
                "Update scripts/deploy.sh to quote paths.",
                &["scripts/deploy.sh"],
            ),
            (
                "Update docs/guide.md with the new flag.",
                &["docs/guide.md"],
            ),
            (
                "Update tools/report.py. Do not change any other file.",
                &["tools/report.py"],
            ),
            (
                "Add a `--quiet` flag to `scripts/deploy.sh`.",
                &["scripts/deploy.sh"],
            ),
            (
                "Please remove the debug output\nfrom scripts/deploy.sh.",
                &["scripts/deploy.sh"],
            ),
            (
                "In scripts/deploy.sh, add `See the. old. note` unless it is there.",
                &["scripts/deploy.sh"],
            ),
            ("Fix examples/keep.sh.", &["examples/keep.sh"]),
            (
                "Fix the parser in tools/report.py. Update docs/guide.md.",
                &["tools/report.py", "docs/guide.md"],
            ),
            (
                "Update docs/guide.md, tools/report.py, and deploy.sh.",
                &["docs/guide.md", "tools/report.py", "scripts/deploy.sh"],
            ),
        ] {
            assert!(names(text, assigned), "{text}");
        }
        for (text, assigned) in [
            // Inferred, partial and excess scope.
            ("Fix the review issue", &["scripts/deploy.sh"][..]),
            (
                "Fix scripts/deploy.sh",
                &["scripts/deploy.sh", "docs/guide.md"],
            ),
            (
                "Fix scripts/deploy.sh and docs/guide.md",
                &["scripts/deploy.sh"],
            ),
            ("Fix scripts/deploy.sh", &[]),
            // A bare name shared by two files without an exact root match.
            ("Fix example.toml.", &["docs/example.toml"]),
            // Directories, globs, traversal, missing and absolute paths.
            ("Fix everything in scripts/", &["scripts/deploy.sh"]),
            ("Fix ./scripts/deploy.sh in docs/", &["scripts/deploy.sh"]),
            ("Fix scripts/*.sh", &["scripts/deploy.sh"]),
            ("Fix scripts/../scripts/deploy.sh", &["scripts/deploy.sh"]),
            (
                "Fix scripts/deploy.sh like scripts/old.sh",
                &["scripts/deploy.sh"],
            ),
            ("Fix /scripts/deploy.sh", &["scripts/deploy.sh"]),
            // Files that the goal protects.
            ("Do not touch scripts/deploy.sh", &["scripts/deploy.sh"]),
            (
                "Fix the bug without editing deploy.sh",
                &["scripts/deploy.sh"],
            ),
            ("Leave scripts/deploy.sh as it is", &["scripts/deploy.sh"]),
            ("Keep scripts/deploy.sh unchanged", &["scripts/deploy.sh"]),
            (
                "scripts/deploy.sh must not be changed",
                &["scripts/deploy.sh"],
            ),
            ("scripts/deploy.sh は変更しない", &["scripts/deploy.sh"]),
            ("Update tools/report.py（説明のみ）", &["tools/report.py"]),
            // Negation anywhere, even where a reader could tell it is harmless.
            (
                "Do not rename the flag. Update tools/report.py.",
                &["tools/report.py"],
            ),
            // Files that are described, cited or quoted but not ordered edited.
            (
                "The flag is broken in tools/report.py. Fix it.",
                &["tools/report.py"],
            ),
            (
                "Fix the callers using scripts/deploy.sh",
                &["scripts/deploy.sh"],
            ),
            ("Fix the bug described in docs/guide.md", &["docs/guide.md"]),
            ("Add a link to docs/guide.md", &["docs/guide.md"]),
            ("Add scripts/deploy.sh to the docs", &["scripts/deploy.sh"]),
            (
                "Update scripts/deploy.sh references in the docs",
                &["scripts/deploy.sh"],
            ),
            (
                "Update tools/report.py to match scripts/deploy.sh",
                &["tools/report.py", "scripts/deploy.sh"],
            ),
            (
                "Add 'a note in scripts/deploy.sh now' to the page",
                &["scripts/deploy.sh"],
            ),
            ("Update scripts/deploy.sh's callers", &["scripts/deploy.sh"]),
            ("Make sure scripts/deploy.sh works", &["scripts/deploy.sh"]),
            (
                "Changes we rejected:\n- Update scripts/deploy.sh",
                &["scripts/deploy.sh"],
            ),
            (
                "Explain the plan. Update scripts/deploy.sh.",
                &["scripts/deploy.sh"],
            ),
        ] {
            assert!(!names(text, assigned), "{text}");
        }
    }

    #[test]
    fn goal_that_excludes_cites_or_only_reads_a_file_never_names_it() {
        let files = ["scripts/deploy.sh", "tools/report.py"]
            .map(PathBuf::from)
            .into_iter()
            .collect::<BTreeSet<_>>();
        let scopes = [
            vec![PathBuf::from("scripts/deploy.sh")],
            vec![
                PathBuf::from("scripts/deploy.sh"),
                PathBuf::from("tools/report.py"),
            ],
        ];
        for text in [
            "Update tools/report.py. Do not touch scripts/deploy.sh.",
            "Update tools/report.py. Make no changes to scripts/deploy.sh.",
            "Update tools/report.py with no edits to scripts/deploy.sh.",
            "Update tools/report.py. You shouldn't change scripts/deploy.sh.",
            "Update tools/report.py. You shouldn\u{2019}t change scripts/deploy.sh.",
            "Update tools/report.py. You mustn't touch scripts/deploy.sh.",
            "Update tools/report.py. You cannot modify scripts/deploy.sh.",
            "Update tools/report.py. You can't modify scripts/deploy.sh.",
            "Update tools/report.py. Keep scripts/deploy.sh as is.",
            "Update tools/report.py. scripts/deploy.sh is out of scope.",
            "Update tools/report.py. scripts/deploy.sh is off limits.",
            "Update tools/report.py. scripts/deploy.sh is read-only.",
            "Update tools/report.py. Refrain from editing scripts/deploy.sh.",
            "Update tools/report.py. Leave scripts/deploy.sh alone.",
            "Update tools/report.py instead of scripts/deploy.sh.",
            "Update tools/report.py rather than scripts/deploy.sh.",
            "Update tools/report.py except scripts/deploy.sh.",
            "Update tools/report.py, never scripts/deploy.sh.",
            "Update tools/report.py. Skip scripts/deploy.sh.",
            "Update tools/report.py.\nDo not modify:\n- scripts/deploy.sh",
            "Update tools/report.py.\n\nOut of scope:\n- scripts/deploy.sh",
            "Update tools/report.py but do not\ntouch scripts/deploy.sh.",
            "Update tools/report.py and scripts/deploy.sh. The latter stays as it is.",
            "Make no changes to scripts/deploy.sh.",
            "Reduce the deploy output but you mustn't edit scripts/deploy.sh.",
            "Make the report quieter, for example like \"scripts/deploy.sh\".",
            "Make the report quieter, e.g. scripts/deploy.sh.",
            "Explain what scripts/deploy.sh does.",
            "Describe scripts/deploy.sh.",
            "Summarize scripts/deploy.sh.",
            "Investigate the failure in scripts/deploy.sh.",
            "Review only scripts/deploy.sh.",
            "What does scripts/deploy.sh do?",
            // A path that starts a new clause.
            "Fix tools/report.py and scripts/deploy.sh will work again.",
            "Fix tools/report.py and scripts/deploy.sh will follow in another PR.",
            "Fix the bug in tools/report.py and scripts/deploy.sh will follow.",
            "Update tools/report.py, scripts/deploy.sh is fine.",
            "Update tools/report.py, scripts/deploy.sh belongs to another team.",
            "Update tools/report.py and scripts/deploy.sh are fine.",
            "Update tools/report.py and scripts/deploy.sh looks good.",
            "Make tools/report.py quieter, scripts/deploy.sh is fine.",
            "Update scripts/deploy.sh for example.",
            // Questions, status requests and dry runs.
            "Can you fix scripts/deploy.sh?",
            "Update me on the failures in scripts/deploy.sh.",
            "Update us on scripts/deploy.sh.",
            "Update the team on the failures in scripts/deploy.sh.",
            "Clarify how retries work in scripts/deploy.sh.",
            "Correct me if I am wrong about the loop in scripts/deploy.sh.",
            "Fix what fails in scripts/deploy.sh.",
            "In scripts/deploy.sh, change what fails.",
            "Would you change scripts/deploy.sh or is it fine?",
            "Update scripts/deploy.sh as a dry run, just tell me what would change.",
            "Update scripts/deploy.sh with a dry-run.",
            "Update scripts/deploy.sh. Just tell the team.",
            "Update scripts/deploy.sh. Tell me what changed.",
            "Update scripts/deploy.sh to check whether it works.",
            "Update scripts/deploy.sh. Let me know.",
            "Update scripts/deploy.sh to report on failures.",
            // Exclusions that refer back to a named file.
            "Update tools/report.py and scripts/deploy.sh. Hold off on the second one.",
            "Update tools/report.py and scripts/deploy.sh. Disregard the second file.",
            "Update tools/report.py and scripts/deploy.sh apart from the second.",
            "Update tools/report.py and scripts/deploy.sh to quote paths apart from the second.",
            "Update tools/report.py and scripts/deploy.sh to quote paths aside from the second.",
            "Update tools/report.py and scripts/deploy.sh to quote paths other than the second.",
            "Update tools/report.py and scripts/deploy.sh. Ignore the second.",
            "Update tools/report.py and scripts/deploy.sh. Defer the second.",
            "Update tools/report.py and scripts/deploy.sh. Postpone the second.",
            "Update tools/report.py and scripts/deploy.sh. Skip the second.",
            "Update tools/report.py and scripts/deploy.sh. The second belongs to another team.",
            "Update tools/report.py and scripts/deploy.sh. Update: another team owns deploy.",
            "Update tools/report.py and scripts/deploy.sh. Change the first.",
            // Only the exact sentence confirms the scope.
            "Update tools/report.py and scripts/deploy.sh. Do not change scripts/deploy.sh any other file.",
            "Update tools/report.py and scripts/deploy.sh. Do not change any other file scripts/deploy.sh.",
            "Update tools/report.py and scripts/deploy.sh. Do not change any other file: scripts/deploy.sh",
        ] {
            for assigned in &scopes {
                assert!(
                    !goal_explicitly_names_files(text, &files, assigned),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn goal_that_works_from_a_document_never_names_it() {
        for extension in ["md", "txt", "rst", "adoc", "org"] {
            let path = format!("docs/PLAN.{extension}");
            let assigned = [PathBuf::from(&path)];
            let files = assigned.iter().cloned().collect::<BTreeSet<_>>();
            for request in [
                "Implement the plan in",
                "Resolve the comments in",
                "Handle the cases in",
                "Fix the issues in",
                "Fix the findings in",
                "Fix the failures in",
                "Address the comments in",
                "Follow the steps in",
            ] {
                let text = format!("{request} {path}.");
                assert!(
                    !goal_explicitly_names_files(&text, &files, &assigned),
                    "{text}"
                );
            }
            for text in [
                format!("In {path}, implement the plan."),
                format!("In {path}, fix the issues."),
            ] {
                assert!(
                    !goal_explicitly_names_files(&text, &files, &assigned),
                    "{text}"
                );
            }
            for text in [
                format!("Fix the wording in {path}."),
                format!("Document the new flag in {path}."),
                format!("In {path}, add a summary."),
            ] {
                assert!(
                    goal_explicitly_names_files(&text, &files, &assigned),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn pure_task_input_validation_uses_exact_fragment_rules_without_repository_access() {
        for (index, (title, body)) in [
            ("", "".to_string()),
            ("", " \t\r\n\u{2003}".to_string()),
            ("", "##\n# \n".to_string()),
            ("", "x".repeat(TASK_SPEC_MAX_FRAGMENT_BYTES + 1)),
            ("", "- scope\n".repeat(TASK_SPEC_MAX_FRAGMENTS + 1)),
            ("", "x".repeat(TASK_SPEC_MAX_TOTAL_BYTES + 1)),
            ("a valid title", "a valid body".to_string()),
            ("", "  Review source.rs without edits.\n".to_string()),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(validate_task_spec_input(title, &body).is_ok(), index >= 6);
            assert_eq!(
                validate_task_spec_input(title, &body).map_err(|error| error.to_string()),
                task_spec_fragments(title, &body)
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
            );
        }
        assert!(validate_task_spec_input("", "Review source.rs").is_ok());
    }

    const CONTENTION_RESILIENT_INVENTORY_DURATION: Duration = Duration::from_secs(600);

    static CONTENTION_RESILIENT_INVENTORY_TEST_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
        std::sync::OnceLock::new();

    struct RepositoryInventoryDurationOverride {
        previous: Option<Duration>,
    }

    impl RepositoryInventoryDurationOverride {
        fn set(duration: Duration) -> Self {
            let previous = REPOSITORY_INVENTORY_DURATION_OVERRIDE
                .with(|override_duration| override_duration.replace(Some(duration)));
            Self { previous }
        }
    }

    impl Drop for RepositoryInventoryDurationOverride {
        fn drop(&mut self) {
            REPOSITORY_INVENTORY_DURATION_OVERRIDE
                .with(|override_duration| override_duration.set(self.previous));
        }
    }

    fn run_contention_resilient_inventory_test<R>(test: impl FnOnce() -> R) -> R {
        let lock = CONTENTION_RESILIENT_INVENTORY_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _duration_override =
            RepositoryInventoryDurationOverride::set(CONTENTION_RESILIENT_INVENTORY_DURATION);
        let result = test();
        drop(lock);
        result
    }

    #[test]
    fn provider_rate_limit_crosses_planning_boundary_and_latches_workspace_pool() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        let detail = "planner tokens per minute";
        let rolling_guard = crate::budget_ledger::bind_rolling_budget(
            repo,
            crate::budget_ledger::RollingBudgetQuota {
                max_tokens: Some(10_000),
                max_cost_usd: None,
                window_seconds: 60,
            },
            "planning-rate-limit-run",
        )
        .expect("bind rolling workspace budget");
        let config = ProviderPlanningConfig::new("rate-limited", "planner-model");
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider.push_outcome(
            "rate-limited-proposal",
            FakeOutcome::Failure(ProviderError::RateLimited(detail.to_string())),
        );

        let error = complete_provider_planning_request(
            &mut provider,
            &config,
            "rate-limited-proposal".to_string(),
            "provider task decomposition",
            serde_json::json!({"fixture": "rate_limit"}),
        )
        .expect_err("rate-limited provider must fail planning");
        assert_eq!(
            error.downcast_ref::<ProviderError>(),
            Some(&ProviderError::RateLimited(detail.to_string()))
        );
        drop(rolling_guard);

        let ledger = crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(repo)
            .expect("reopen workspace ledger");
        let latch = ledger
            .active_rate_limit(
                crate::budget_ledger::DEFAULT_RATE_LIMIT_POOL,
                crate::budget_ledger::unix_now().expect("current time"),
            )
            .expect("planning provider boundary must latch the default workspace pool");
        assert_eq!(latch.pool, crate::budget_ledger::DEFAULT_RATE_LIMIT_POOL);
        assert_eq!(latch.detail, detail);
        assert_eq!(provider.calls().len(), 1);
    }

    #[test]
    fn propose_task_paths_does_not_match_common_symbol_words() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/run.rs", "pub fn run() {}\n");
        write_file(repo, "src/new.rs", "pub fn new() {}\n");
        write_file(repo, "src/status.rs", "pub struct Status;\n");

        let paths = propose_task_paths(
            repo,
            "Run the new status check",
            "The task text uses common workflow words, not specific symbols.",
        )
        .expect("propose paths");

        assert_eq!(paths, Vec::<PathBuf>::new());
    }

    #[test]
    fn propose_task_paths_requires_standalone_short_identifier_tokens() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/api.rs", "pub fn api() {}\n");

        let incidental =
            propose_task_paths(repo, "Repair rapid retry", "").expect("propose incidental paths");
        assert_eq!(incidental, Vec::<PathBuf>::new());

        let explicit =
            propose_task_paths(repo, "Repair api retry", "").expect("propose explicit paths");
        assert_eq!(explicit, vec![PathBuf::from("src/api.rs")]);
    }

    #[test]
    fn propose_task_paths_matches_real_symbol_mentions() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/worktree.rs", "pub struct WorktreeManager;\n");
        write_file(repo, "src/planning.rs", "pub fn propose_task_paths() {}\n");

        let paths = propose_task_paths(
            repo,
            "Update WorktreeManager",
            "Keep propose_task_paths conservative.",
        )
        .expect("propose paths");

        assert_eq!(
            paths,
            vec![
                PathBuf::from("src/planning.rs"),
                PathBuf::from("src/worktree.rs")
            ]
        );
    }

    #[test]
    fn propose_task_paths_routes_docs_and_rust_tasks_separately() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "README.md", "# Project\n");
            write_file(repo, "docs/guide.md", "# Guide\n");
            write_file(repo, "src/worktree.rs", "pub struct WorktreeManager;\n");

            let docs_paths = propose_task_paths(repo, "Update docs", "Refresh documentation.")
                .expect("propose docs paths");
            assert_eq!(
                docs_paths,
                vec![PathBuf::from("README.md"), PathBuf::from("docs/guide.md")]
            );

            let rust_paths =
                propose_task_paths(repo, "Repair WorktreeManager", "").expect("propose rust paths");
            assert_eq!(rust_paths, vec![PathBuf::from("src/worktree.rs")]);
        });
    }

    #[test]
    fn propose_task_path_proposal_keeps_empty_result_without_readme() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/lib.rs", "pub fn unrelated() {}\n");

        let proposal = propose_task_path_proposal(repo, "Unmatched task", "")
            .expect("propose task path proposal");

        assert_eq!(proposal.paths, Vec::<PathBuf>::new());
        assert!(!proposal.diagnostics.degraded);
        assert!(proposal.diagnostics.notes.is_empty());
    }

    #[test]
    fn propose_task_path_proposal_reports_filename_only_degradation() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/planning.rs", "pub fn propose_task_paths() {}\n");

            let proposal = propose_task_path_proposal(repo, "Repair planning", "")
                .expect("propose degraded paths");

            assert_eq!(proposal.paths, vec![PathBuf::from("src/planning.rs")]);
            assert!(!proposal.diagnostics.degraded);
            assert!(proposal.diagnostics.notes.is_empty());
        });
    }

    #[test]
    fn collapse_covered_paths_removes_children_of_selected_parent() {
        let paths = [
            PathBuf::from("README.md"),
            PathBuf::from("src"),
            PathBuf::from("src/lib.rs"),
            PathBuf::from("src/planning.rs"),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>();

        assert_eq!(
            collapse_covered_paths(paths),
            vec![PathBuf::from("README.md"), PathBuf::from("src")]
        );
    }

    fn assignment_scope(
        id: &str,
        paths: &[&str],
        symbols: &[&str],
        modules: &[&str],
    ) -> TaskAssignmentProposal {
        TaskAssignmentProposal {
            id: id.to_string(),
            task: id.to_string(),
            fragment_ids: vec![format!("fragment-{id}")],
            assigned_paths: paths.iter().map(PathBuf::from).collect(),
            semantic_symbols: symbols.iter().map(|value| value.to_string()).collect(),
            semantic_modules: modules.iter().map(|value| value.to_string()).collect(),
            decision_dependencies: Vec::new(),
        }
    }

    fn provider_assignment(
        id: &str,
        task: &str,
        fragment_id: &str,
        path: &str,
    ) -> TaskAssignmentProposal {
        TaskAssignmentProposal {
            id: id.to_string(),
            task: task.to_string(),
            fragment_ids: vec![fragment_id.to_string()],
            assigned_paths: vec![PathBuf::from(path)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            decision_dependencies: Vec::new(),
        }
    }

    fn provider_tree_leaf(
        id: &str,
        task: &str,
        fragment_ids: &[&str],
        path: &str,
    ) -> ProviderTaskAssignmentTree {
        ProviderTaskAssignmentTree {
            new_files: Vec::new(),
            id: id.to_string(),
            task: task.to_string(),
            fragment_ids: fragment_ids.iter().map(|id| (*id).to_string()).collect(),
            assigned_paths: vec![PathBuf::from(path)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            decision_dependencies: Vec::new(),
            child_assignments: Vec::new(),
        }
    }

    #[test]
    fn task_assignment_disjointness_detects_equal_and_hierarchical_paths() {
        let assignments = vec![
            assignment_scope("left", &["src"], &[], &[]),
            assignment_scope("equal", &["src"], &[], &[]),
            assignment_scope("child", &["src/planning.rs"], &[], &[]),
        ];

        let report = task_assignment_disjointness(&assignments).expect("disjointness");

        assert!(!report.disjoint);
        assert_eq!(
            report
                .conflicts
                .iter()
                .filter(|conflict| conflict.kind == TaskScopeConflictKind::PathOverlap)
                .count(),
            3
        );
    }

    #[test]
    fn task_assignment_disjointness_detects_post_normalization_path_collisions() {
        let assignments = vec![
            assignment_scope("left", &["src/../README.md"], &[], &[]),
            assignment_scope("right", &["README.md"], &[], &[]),
        ];

        let report = task_assignment_disjointness(&assignments).expect("disjointness");

        assert!(!report.disjoint);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].kind, TaskScopeConflictKind::PathOverlap);
        assert_eq!(report.conflicts[0].left_value, "README.md");
        assert_eq!(report.conflicts[0].right_value, "README.md");
    }

    #[test]
    fn task_assignment_disjointness_detects_semantic_scope_collisions() {
        let assignments = vec![
            assignment_scope(
                "left",
                &[],
                &["crate :: planning :: propose_task_paths"],
                &["planning"],
            ),
            assignment_scope(
                "right",
                &[],
                &["crate::planning::propose_task_paths"],
                &["crate::planning::nested"],
            ),
            assignment_scope("equal-module", &[], &[], &["crate :: planning"]),
        ];

        let report = task_assignment_disjointness(&assignments).expect("disjointness");
        let kinds = report
            .conflicts
            .iter()
            .map(|conflict| conflict.kind)
            .collect::<BTreeSet<_>>();

        assert!(!report.disjoint);
        assert!(kinds.contains(&TaskScopeConflictKind::SymbolOverlap));
        assert!(kinds.contains(&TaskScopeConflictKind::ModuleOverlap));
        assert!(kinds.contains(&TaskScopeConflictKind::ModuleHierarchyOverlap));
        assert!(kinds.contains(&TaskScopeConflictKind::ModuleSymbolOverlap));
    }

    #[test]
    fn task_assignment_disjointness_detects_post_normalization_symbol_collisions() {
        let assignments = vec![
            assignment_scope("relative", &[], &["planning :: propose_task_paths"], &[]),
            assignment_scope(
                "canonical",
                &[],
                &["crate::planning::propose_task_paths"],
                &[],
            ),
        ];

        let report = task_assignment_disjointness(&assignments).expect("disjointness");

        assert!(!report.disjoint);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(
            report.conflicts[0].kind,
            TaskScopeConflictKind::SymbolOverlap
        );
        assert_eq!(
            report.conflicts[0].left_value,
            "crate::planning::propose_task_paths"
        );
        assert_eq!(
            report.conflicts[0].right_value,
            "crate::planning::propose_task_paths"
        );
    }

    #[test]
    fn fan_out_width_warning_is_loud_only_for_a_serialized_independent_plan() {
        let warning = fan_out_width_warning(1, 3).expect("width warning");

        assert_eq!(warning.code, "planning_width_pinned_to_one");
        assert_eq!(warning.configured_max_child_assignments, 1);
        assert_eq!(warning.independent_scope_count, 3);
        assert_eq!(
            warning.to_string(),
            "max_child_assignments is pinned to 1 despite 3 independent scopes; this plan serializes work that can fan out"
        );
        assert!(fan_out_width_warning(4, 3).is_none());
        assert!(fan_out_width_warning(1, 1).is_none());
    }

    #[test]
    fn optional_provider_uses_heuristic_fallback_when_unconfigured() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let config = ProviderPlanningConfig::new("fallback", "unused-model");

            let fallback = propose_task_decomposition_with_optional_provider(
                repo,
                "",
                "- Update alpha_task.\n- Update beta_task.",
                None,
                &config,
            )
            .expect("heuristic fallback");
            let heuristic =
                propose_task_decomposition(repo, "", "- Update alpha_task.\n- Update beta_task.")
                    .expect("heuristic proposal");

            assert_eq!(fallback.source(), TaskPlanningSource::Heuristic);
            assert_eq!(fallback.proposal(), &heuristic);
            assert_eq!(fallback.provider_usage(), Usage::default());
            assert_eq!(fallback.replans_used(), 0);
        });
    }

    #[test]
    fn fake_provider_proposes_a_validated_disjoint_plan() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let config = ProviderPlanningConfig::new("fake-planning", "planner-model");
            let provider_plan = ProviderTaskPlan {
                assignments: vec![
                    provider_assignment(
                        "provider-alpha",
                        "Update alpha implementation",
                        "fragment-001",
                        "src/alpha.rs",
                    ),
                    provider_assignment(
                        "provider-beta",
                        "Update beta implementation",
                        "fragment-002",
                        "src/beta.rs",
                    ),
                ],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("fake-planning-proposal", &provider_plan)
                .expect("script provider plan");

            let session = propose_task_decomposition_with_optional_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                Some(&mut provider),
                &config,
            )
            .expect("provider proposal");

            assert_eq!(session.source(), TaskPlanningSource::Provider);
            assert_eq!(session.provider_id(), Some("fake-planner"));
            assert_eq!(session.model(), Some("planner-model"));
            assert_eq!(session.proposal().assignments, provider_plan.assignments);
            assert!(session.proposal().disjointness.disjoint);
            validate_task_assignment_disjointness(&session.proposal().assignments)
                .expect("same deterministic disjointness authority");
            assert_eq!(provider.calls().len(), 1);
            assert_eq!(
                provider.calls()[0].metadata["planning_operation"],
                "provider task decomposition"
            );
            let rendered_prompt = provider.calls()[0].prompt.render();
            assert!(rendered_prompt.contains("src/alpha.rs"));
            assert!(rendered_prompt.contains("fragment-002"));
            println!(
                "provider_plan_demo assignments={} disjoint={} calls={} tokens={}",
                session.proposal().assignments.len(),
                session.proposal().disjointness.disjoint,
                provider.calls().len(),
                session.provider_usage().total_tokens
            );
        });
    }

    #[test]
    fn new_file_names_are_plain_and_compared_portably() {
        for name in [
            "tests/*.py",
            "tests/[ab]?.py",
            "tests/ new.py ",
            " tests/new.py",
            "tests /new.py",
            "tests/new\n.py",
        ] {
            assert!(!is_plain_new_file_name(name), "{name:?}");
        }
        assert!(is_plain_new_file_name("tests/new file-1.py"));

        let key = |path: &str| portable_path_key(Path::new(path));
        for (left, right) in [
            ("tests/HELPER.py", "tests/helper.py"),
            ("tests/\u{e9}.py", "tests/e\u{301}.py"),
            ("tests/\u{c9}.py", "tests/e\u{301}.py"),
            ("tests/\u{30ac}.py", "tests/\u{30ab}\u{3099}.py"),
            ("tests/stra\u{df}e.py", "tests/strasse.py"),
            ("tests/STRA\u{1e9e}E.py", "tests/strasse.py"),
            (
                "tests/\u{3bb}\u{3cc}\u{3b3}\u{3bf}\u{3c2}.py",
                "tests/\u{3bb}\u{3cc}\u{3b3}\u{3bf}\u{3c3}.py",
            ),
            (
                "tests/\u{39b}\u{38c}\u{393}\u{39f}\u{3a3}.py",
                "tests/\u{3bb}\u{3cc}\u{3b3}\u{3bf}\u{3c2}.py",
            ),
        ] {
            assert!(key(left).is_some(), "{left}");
            assert_eq!(key(left), key(right), "{left} {right}");
        }
        for (left, right) in [
            ("tests/\u{e9}.py", "tests/e.py"),
            ("tests/a_b.py", "tests/a-b.py"),
            ("tests/\u{30ab}.py", "tests/\u{30ac}.py"),
            ("tests/1\u{e9}2.py", "tests/12.py"),
        ] {
            assert!(key(left).is_some() && key(right).is_some());
            assert_ne!(key(left), key(right), "{left} {right}");
        }
        assert_eq!(key("Tests/007 A.py").as_deref(), Some("tests/007 a.py"));
        // A mark with no base letter has no portable form.
        assert_eq!(key("tests/\u{301}.py"), None);
    }

    /// `ß`/`ss` and `ς`/`σ` name one file on a case-insensitive filesystem, both
    /// between two planned files and against a tracked file.
    #[test]
    fn case_folded_new_file_names_collide_in_a_provider_plan() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        let repository = git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
        write_file(repo, "src/gasse.py", "X = 1\n");
        let mut index = repository.index().expect("index");
        for path in ["src/alpha.rs", "src/gasse.py"] {
            index.add_path(Path::new(path)).expect("stage");
        }
        index.write().expect("write index");
        for (new_files, expected) in [
            (
                vec!["src/stra\u{df}e.py", "src/strasse.py"],
                "repeats new file",
            ),
            (
                vec!["src/\u{3bf}\u{3c2}.py", "src/\u{3bf}\u{3c3}.py"],
                "repeats new file",
            ),
            (
                vec!["src/ga\u{df}e.py"],
                // A case-insensitive filesystem already finds the tracked file.
                if cfg!(target_os = "macos") {
                    "cannot create new file"
                } else {
                    "differs only in letter case or Unicode form"
                },
            ),
        ] {
            let config = ProviderPlanningConfig::new("folded", "planner-model")
                .with_inventory_mode(ProviderInventoryMode::SelfExplore);
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response(
                    "folded-proposal",
                    &serde_json::json!({"assignments": [{
                        "id": "alpha", "task": "Update alpha",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": ["src/alpha.rs"], "new_files": new_files,
                        "semantic_symbols": [], "semantic_modules": []
                    }]}),
                )
                .expect("script reply");
            let error = with_index_inventory_for_test(|| {
                propose_task_decomposition_with_provider(
                    repo,
                    "",
                    "Update alpha behavior.",
                    &mut provider,
                    &config,
                )
            })
            .expect_err("colliding new files");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }

    #[test]
    fn only_a_self_exploring_provider_may_ask_the_owner() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        let repository = git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
        let mut index = repository.index().expect("index");
        index.add_path(Path::new("src/alpha.rs")).expect("stage");
        index.write().expect("write index");
        let embedded = ProviderPlanningConfig::new("owner", "planner-model");
        let explore = embedded
            .clone()
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);
        for (config, may_ask) in [(embedded, false), (explore, true)] {
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response(
                    "owner-proposal",
                    &serde_json::json!({"needs_owner": {"question": " Which alpha? "}}),
                )
                .expect("script reply");
            let error = with_index_inventory_for_test(|| {
                propose_task_decomposition_with_provider(
                    repo,
                    "",
                    "Update alpha behavior.",
                    &mut provider,
                    &config,
                )
            })
            .expect_err("a question is not a plan");
            assert_eq!(
                error.downcast_ref::<ProviderNeedsOwner>(),
                may_ask
                    .then(|| ProviderNeedsOwner(OwnerQuestion {
                        question: "Which alpha?".to_string(),
                        reason: None,
                        options: Vec::new(),
                    }))
                    .as_ref()
            );
            let prompt = provider.calls()[0].prompt.render();
            assert_eq!(prompt.contains("needs_owner"), may_ask);
        }
    }

    #[test]
    fn an_owner_question_has_no_invisible_characters() {
        let question = |question: &str, reason: &str, option: &str| {
            OwnerQuestion {
                question: question.to_string(),
                reason: Some(reason.to_string()),
                options: vec!["alpha".to_string(), option.to_string()],
            }
            .validated()
        };
        question("Which \u{3b1}?", "Zwei M\u{f6}glichkeiten.", "\u{30ac}").expect("plain text");
        for ch in [
            '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}', '\u{200e}',
            '\u{200f}', '\u{61c}', '\u{200b}', '\u{200d}', '\u{feff}', '\u{2060}', '\u{85}',
        ] {
            // At the edges as well, where trimming must not hide it.
            for text in [format!("al{ch}pha"), format!("alpha{ch}"), ch.to_string()] {
                for (field, result) in [
                    ("question", question(&text, "reason", "beta")),
                    ("reason", question("Which?", &text, "beta")),
                    ("option", question("Which?", "reason", &text)),
                ] {
                    let error = result.expect_err("refused").to_string();
                    assert!(
                        error.starts_with(&format!("needs_owner {field} contains")),
                        "{text:?}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn inventory_mode_and_new_files_are_backward_compatible() {
        let old = serde_json::json!({
            "id": "alpha", "task": "Update alpha", "fragment_ids": ["fragment-001"],
            "assigned_paths": ["src/alpha.rs"], "semantic_symbols": [], "semantic_modules": []
        });
        let node: ProviderTaskAssignmentTree =
            serde_json::from_value(old.clone()).expect("old assignment");
        assert!(node.new_files.is_empty());
        assert_eq!(serde_json::to_value(&node).expect("encode"), old);

        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        let repository = git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
        let mut index = repository.index().expect("index");
        index.add_path(Path::new("src/alpha.rs")).expect("stage");
        index.write().expect("write index");
        let embedded = ProviderPlanningConfig::new("compatible", "planner-model");
        assert_eq!(embedded.inventory_mode, ProviderInventoryMode::Embedded);
        let explore = embedded
            .clone()
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);
        for (config, lists_paths) in [(embedded, true), (explore, false)] {
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response(
                    "compatible-proposal",
                    &serde_json::json!({"assignments": [old.clone()]}),
                )
                .expect("script reply");
            let session = with_index_inventory_for_test(|| {
                propose_task_decomposition_with_provider(
                    repo,
                    "",
                    "Update alpha behavior.",
                    &mut provider,
                    &config,
                )
            })
            .expect("valid plan");
            assert_eq!(
                session.proposal().assignments[0].assigned_paths,
                [PathBuf::from("src/alpha.rs")]
            );
            let prompt = provider.calls()[0].prompt.render();
            assert_eq!(prompt.contains("src/alpha.rs"), lists_paths);
        }
    }

    #[test]
    fn provider_plan_rejects_overlapping_assignments() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/shared.rs", "pub fn shared() {}\n");
            let config = ProviderPlanningConfig::new("overlap", "planner-model");
            let provider_plan = ProviderTaskPlan {
                assignments: vec![
                    provider_assignment(
                        "left",
                        "Update left behavior",
                        "fragment-001",
                        "src/shared.rs",
                    ),
                    provider_assignment(
                        "right",
                        "Update right behavior",
                        "fragment-002",
                        "src/shared.rs",
                    ),
                ],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("overlap-proposal", &provider_plan)
                .expect("script provider plan");

            let error = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update left behavior.\n- Update right behavior.",
                &mut provider,
                &config,
            )
            .expect_err("overlapping provider assignments must fail");

            let message = error.to_string();
            assert!(
                message.contains("failed disjointness validation") || message.contains("overlap"),
                "unexpected overlap error: {message}"
            );
        });
    }

    #[test]
    fn fake_provider_replans_from_feedback_with_a_hard_attempt_limit() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            write_file(repo, "src/gamma.rs", "pub fn gamma_task() {}\n");
            let config = ProviderPlanningConfig::new("feedback", "planner-model");
            let initial = ProviderTaskPlan {
                assignments: vec![
                    provider_assignment("alpha", "Update alpha", "fragment-001", "src/alpha.rs"),
                    provider_assignment("beta", "Update beta", "fragment-002", "src/beta.rs"),
                ],
            };
            let first_replan = ProviderTaskPlan {
                assignments: vec![provider_assignment(
                    "beta-revised",
                    "Move the failing beta work to the discovered implementation",
                    "fragment-002",
                    "src/gamma.rs",
                )],
            };
            let second_replan = ProviderTaskPlan {
                assignments: vec![provider_assignment(
                    "beta-final",
                    "Retry beta with the corrected scope",
                    "fragment-002",
                    "src/beta.rs",
                )],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("feedback-proposal", &initial)
                .expect("script initial plan")
                .push_json_response("feedback-replan-01", &first_replan)
                .expect("script first re-plan")
                .push_json_response("feedback-replan-02", &second_replan)
                .expect("script second re-plan");
            let mut session = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &config,
            )
            .expect("initial provider plan");
            let first_feedback = TaskExecutionFeedback {
                completed_assignment_ids: vec!["alpha".to_string()],
                failed_assignment_ids: vec!["beta".to_string()],
                coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                notes: vec!["execution found the implementation in gamma".to_string()],
            };

            replan_task_decomposition_with_provider(
                repo,
                &mut session,
                &first_feedback,
                &mut provider,
                &config,
            )
            .expect("first feedback re-plan");

            assert_eq!(session.replans_used(), 1);
            assert_eq!(session.proposal().assignments, first_replan.assignments);
            assert!(session.proposal().disjointness.disjoint);
            let first_replan_prompt = provider.calls()[1].prompt.render();
            assert!(first_replan_prompt.contains("execution found the implementation in gamma"));
            assert!(first_replan_prompt.contains("fragment-001"));
            assert!(first_replan_prompt.contains("completed_assignment_ids"));

            let second_feedback = TaskExecutionFeedback {
                failed_assignment_ids: vec!["beta-revised".to_string()],
                notes: vec!["validation still fails".to_string()],
                ..TaskExecutionFeedback::default()
            };
            replan_task_decomposition_with_provider(
                repo,
                &mut session,
                &second_feedback,
                &mut provider,
                &config,
            )
            .expect("second feedback re-plan");
            assert_eq!(session.replans_used(), MAX_PROVIDER_REPLANS);
            assert_eq!(session.proposal().assignments, second_replan.assignments);

            let limit_error = replan_task_decomposition_with_provider(
                repo,
                &mut session,
                &second_feedback,
                &mut provider,
                &config,
            )
            .expect_err("third re-plan must be rejected");
            assert!(limit_error.to_string().contains("limit of 2 attempt"));
            assert_eq!(provider.calls().len(), 3);
            println!(
                "provider_replan_demo replans={} final_paths={:?} calls={} limit={}",
                session.replans_used(),
                session.proposal().assignments[0].assigned_paths,
                provider.calls().len(),
                MAX_PROVIDER_REPLANS
            );
        });
    }

    #[test]
    fn fake_provider_proposes_a_recursive_tree_and_flattens_executable_leaves() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let config =
                ProviderPlanningConfig::new("recursive", "planner-model").with_max_depth(3);
            let provider_plan = ProviderRecursiveTaskPlan {
                assignments: vec![ProviderTaskAssignmentTree {
                    new_files: Vec::new(),
                    id: "parent".to_string(),
                    task: "Coordinate alpha and beta".to_string(),
                    fragment_ids: vec!["fragment-001".to_string(), "fragment-002".to_string()],
                    assigned_paths: vec![
                        PathBuf::from("src/alpha.rs"),
                        PathBuf::from("src/beta.rs"),
                    ],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: Vec::new(),
                    child_assignments: vec![
                        provider_tree_leaf(
                            "alpha",
                            "Update alpha",
                            &["fragment-001"],
                            "src/alpha.rs",
                        ),
                        provider_tree_leaf("beta", "Update beta", &["fragment-002"], "src/beta.rs"),
                    ],
                }],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("recursive-proposal", &provider_plan)
                .expect("script recursive plan");

            let session = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &config,
            )
            .expect("recursive provider proposal");

            assert_eq!(session.source(), TaskPlanningSource::Provider);
            assert_eq!(session.proposal().assignments.len(), 2);
            assert_eq!(session.proposal().assignments[0].id, "alpha");
            assert_eq!(session.proposal().assignments[1].id, "beta");
            assert!(session.proposal().disjointness.disjoint);
            assert_eq!(session.provider_assignment_tree().len(), 1);
            assert_eq!(session.provider_assignment_tree()[0].id, "parent");
            assert_eq!(
                session.provider_assignment_tree()[0]
                    .child_assignments
                    .len(),
                2
            );
        });
    }

    #[test]
    fn recursive_provider_plan_rejects_internal_fragment_union_mismatch() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let config = ProviderPlanningConfig::new("union-mismatch", "planner-model");
            let provider_plan = ProviderRecursiveTaskPlan {
                assignments: vec![ProviderTaskAssignmentTree {
                    new_files: Vec::new(),
                    id: "parent".to_string(),
                    task: "Coordinate work".to_string(),
                    fragment_ids: vec!["fragment-001".to_string()],
                    assigned_paths: vec![
                        PathBuf::from("src/alpha.rs"),
                        PathBuf::from("src/beta.rs"),
                    ],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: Vec::new(),
                    child_assignments: vec![
                        provider_tree_leaf(
                            "alpha",
                            "Update alpha",
                            &["fragment-001"],
                            "src/alpha.rs",
                        ),
                        provider_tree_leaf("beta", "Update beta", &["fragment-002"], "src/beta.rs"),
                    ],
                }],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("union-mismatch-proposal", &provider_plan)
                .expect("script mismatched tree");

            let error = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &config,
            )
            .expect_err("mismatched internal fragments must fail");
            assert!(error
                .to_string()
                .contains("fragment_ids must exactly match its descendant executable leaves"));
        });
    }

    #[test]
    fn recursive_provider_plan_rejects_depth_and_reclaimed_completed_scope() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let deep_config =
                ProviderPlanningConfig::new("too-deep", "planner-model").with_max_depth(1);
            let deep_plan = ProviderRecursiveTaskPlan {
                assignments: vec![ProviderTaskAssignmentTree {
                    new_files: Vec::new(),
                    id: "parent".to_string(),
                    task: "Coordinate work".to_string(),
                    fragment_ids: vec!["fragment-001".to_string(), "fragment-002".to_string()],
                    assigned_paths: vec![
                        PathBuf::from("src/alpha.rs"),
                        PathBuf::from("src/beta.rs"),
                    ],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: Vec::new(),
                    child_assignments: vec![
                        provider_tree_leaf(
                            "alpha",
                            "Update alpha",
                            &["fragment-001"],
                            "src/alpha.rs",
                        ),
                        provider_tree_leaf("beta", "Update beta", &["fragment-002"], "src/beta.rs"),
                    ],
                }],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("too-deep-proposal", &deep_plan)
                .expect("script deep tree");
            let deep_error = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &deep_config,
            )
            .expect_err("depth overflow must fail");
            assert!(deep_error.to_string().contains("max_depth is 1"));

            let config = ProviderPlanningConfig::new("reclaim", "planner-model");
            let initial = ProviderTaskPlan {
                assignments: vec![
                    provider_assignment("alpha", "Update alpha", "fragment-001", "src/alpha.rs"),
                    provider_assignment("beta", "Update beta", "fragment-002", "src/beta.rs"),
                ],
            };
            let reclaim = ProviderTaskPlan {
                assignments: vec![provider_assignment(
                    "beta-revised",
                    "Reuse completed alpha path",
                    "fragment-002",
                    "src/alpha.rs",
                )],
            };
            provider
                .push_json_response("reclaim-proposal", &initial)
                .expect("script initial")
                .push_json_response("reclaim-replan-01", &reclaim)
                .expect("script reclaim");
            let mut session = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &config,
            )
            .expect("initial provider plan");
            let feedback = TaskExecutionFeedback {
                completed_assignment_ids: vec!["alpha".to_string()],
                failed_assignment_ids: vec!["beta".to_string()],
                coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                notes: vec!["do not reclaim alpha".to_string()],
            };
            let reclaim_error = replan_task_decomposition_with_provider(
                repo,
                &mut session,
                &feedback,
                &mut provider,
                &config,
            )
            .expect_err("reclaiming completed scope must fail");
            assert!(reclaim_error
                .to_string()
                .contains("reclaims completed scope"));
        });
    }

    #[test]
    fn authoritative_single_file_goal_stays_single_and_has_no_semantic_leakage() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "RELEASE_NOTES.md", "# Releases\n");
            write_file(
                repo,
                "src/lib.rs",
                "pub fn write() {}\npub fn commit() {}\n",
            );

            let title = "Smoke goal — prove a managed-worktree child write";
            let body = r#"## Goal

Add a single new line at the end of `RELEASE_NOTES.md`. Do not change any other file.

## Spec

- Edit only `RELEASE_NOTES.md`.
- Commit the change with message `docs: child write`.

## Acceptance

- `RELEASE_NOTES.md` ends with the new line and is committed."#;
            let first = propose_task_decomposition(repo, title, body)
                .expect("authoritative single-file proposal");
            let second = propose_task_decomposition(repo, title, body)
                .expect("deterministic authoritative single-file proposal");

            assert_eq!(first, second);
            assert_eq!(first.assignments.len(), 1);
            assert_eq!(first.assignments[0].id, "assignment-001");
            assert_eq!(
                first.assignments[0].assigned_paths,
                vec![PathBuf::from("RELEASE_NOTES.md")]
            );
            assert_eq!(
                first.assignments[0].fragment_ids,
                first
                    .fragments
                    .iter()
                    .map(|fragment| fragment.id.clone())
                    .collect::<Vec<_>>()
            );
            assert!(first.assignments[0].semantic_symbols.is_empty());
            assert!(first.assignments[0].semantic_modules.is_empty());
            assert!(first.coverage_gaps.is_empty());
            assert!(first.disjointness.disjoint);
            assert!(first
                .diagnostics
                .notes
                .iter()
                .any(|note| { note.contains("explicit single-file-only directive") }));
        });
    }

    #[test]
    fn explicit_scope_uses_the_exact_path_even_with_validation_references() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = [
            ("flake.nix", "{}"),
            ("account-manager/flake.nix", "{}"),
            ("only.rs", "fn example() {}"),
            ("tests/session_cli.rs", "fn tmux() {}"),
            ("tests/tmux_backend.rs", "fn tmux() {}"),
        ];
        for (file, contents) in files {
            write_file(repo, file, contents);
        }
        let inventory = files
            .iter()
            .map(|(file, _)| PathBuf::from(file))
            .collect::<Vec<_>>();
        for boundary in [". ", ".", ".\t", ".\n"] {
            let instruction = format!("Scope: flake.nix only{boundary}Add tmux to the default devShell packages in flake.nix so the tests in tests/tmux_backend.rs and tests/session_cli.rs run.");
            let proposal =
                decompose_with_test_inventory(repo, "", &instruction, inventory.clone())?;
            let [assignment] = proposal.assignments.as_slice() else {
                panic!("expected one scoped assignment");
            };
            assert_eq!(assignment.assigned_paths, [PathBuf::from("flake.nix")]);
            assert!(assignment.semantic_symbols.is_empty());
            assert!(assignment.semantic_modules.is_empty());
            assert!(proposal.coverage_gaps.is_empty());
        }

        for (instruction, expected_error) in [
            (
                "Scope: flake.nix only.\nScope: tests/session_cli.rs only.",
                "conflicting single-file scopes",
            ),
            (
                "Scope: flake.nix only. Scope: tests/session_cli.rs only.",
                "conflicting single-file scopes",
            ),
            (
                "Scope: flake.nix only.Scope: tests/session_cli.rs only.",
                "conflicting single-file scopes",
            ),
            (
                "Scope: only.rs only. Scope: flake.nix only.",
                "conflicting single-file scopes",
            ),
            (
                "Scope: ../flake.nix only. Update flake.nix.",
                "must name one exact repository-relative file",
            ),
            (
                "Scope: .git/config only. Update flake.nix.",
                "must name one exact repository-relative file",
            ),
            (
                "Scope: flake.nix and ../other.nix only.",
                "must name one exact repository-relative file",
            ),
            (
                "Scope: .. only. Scope: flake.nix only.",
                "must name one exact repository-relative file",
            ),
            (
                "Scope: src/.. only. Scope: flake.nix only.",
                "must name one exact repository-relative file",
            ),
            (
                "Scope: flake.nix and /other.nix only.",
                "must name one exact repository-relative file",
            ),
        ] {
            let error = decompose_with_test_inventory(repo, "", instruction, inventory.clone())
                .expect_err("invalid explicit file scope must fail closed");
            assert!(error.to_string().contains(expected_error), "{error}");
        }
        let prose = decompose_with_test_inventory(
            repo,
            "",
            "Scope: Rust only. Update tests/tmux_backend.rs.",
            inventory,
        )?;
        assert!(!prose
            .diagnostics
            .notes
            .iter()
            .any(|note| note.contains("explicit single-file-only")));
        Ok(())
    }

    #[test]
    fn explicit_scope_defers_non_single_file_declarations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "src/lib.rs", "pub fn example() {}\n");
        write_file(repo, "README.md", "# Example\n");
        write_file(repo, "only.rs", "fn example() {}\n");
        let inventory = vec![
            PathBuf::from("src/lib.rs"),
            PathBuf::from("README.md"),
            PathBuf::from("only.rs"),
        ];
        let file_set = inventory.iter().cloned().collect();
        for instruction in [
            "Scope: new.txt only.",
            "Scope: src/ only.",
            "Scope: src only.",
            "Scope: src/lib.rs and README.md only.",
            "Scope: src/lib.rs, README.md only.",
            "Scope: `src/lib.rs` and `README.md` only.",
            "Scope: README.md only.rs only.",
            "Scope: README.md only.rs, only.",
            "Scope: README.md only.missing only.",
            "Scope: README.md only.missing, only.",
            "Scope: README.md only.missing only.Add a line.",
        ] {
            assert_eq!(explicit_single_file_scope(instruction, &file_set)?, None);
            assert_eq!(
                authoritative_single_file_assignment("", instruction, &[], &file_set,)?,
                None,
                "{instruction}"
            );
        }
        let proposal =
            decompose_with_test_inventory(repo, "", "Scope: src/ only.", inventory.clone())?;
        assert!(!proposal
            .diagnostics
            .notes
            .iter()
            .any(|note| note.contains("explicit single-file-only")));

        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "Scope: new.txt only. Create a new file named new.txt containing exactly one line: Hello.",
            inventory,
        )?;
        assert_eq!(proposal.assignments.len(), 1);
        assert_eq!(
            proposal.assignments[0].assigned_paths,
            [PathBuf::from("new.txt")]
        );
        assert!(proposal.coverage_gaps.is_empty());
        assert!(proposal
            .diagnostics
            .notes
            .iter()
            .any(|note| note.contains("explicit safe new-file creation directive")));
        assert!(!repo.join("new.txt").exists());
        Ok(())
    }

    #[test]
    fn literal_existing_file_edits_bind_before_semantic_inference() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "README.md", "# Scratch repository\n");
        write_file(repo, "docs/x.md", "# Documentation\n");
        write_file(repo, "src/lib.rs", "pub fn append() {}\npub fn add() {}\n");
        for (task, target) in [
            (
                "Update README.md: append one final line that reads exactly\n`Hello from MARS`\nDo not change any other file.",
                "README.md",
            ),
            (
                "Append one final line that reads exactly `Hello from MARS` to README.md. Do not change any other file.",
                "README.md",
            ),
            (
                "In README.md, add one line: `Hello from MARS`. Do not change any other file.",
                "README.md",
            ),
            (
                "Update `docs/x.md` to append exactly one line: `Hello from MARS`.",
                "docs/x.md",
            ),
            ("Append `Hello from MARS` to README.md.", "README.md"),
            ("In README.md, add 'Hello from MARS'.", "README.md"),
            ("Update `docs/x.md` to append \"Hello from MARS\".", "docs/x.md"),
            ("In README.md, add 'Hello  from MARS'.", "README.md"),
        ] {
            let proposal = decompose_with_test_inventory(
                repo,
                "",
                task,
                ["README.md", "docs/x.md", "src/lib.rs"]
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
            )
            .expect("literal existing-file proposal");
            assert_eq!(proposal.assignments.len(), 1, "{task}");
            let assignment = &proposal.assignments[0];
            assert_eq!(assignment.task, task, "exact literal whitespace must survive");
            assert_eq!(assignment.assigned_paths, vec![PathBuf::from(target)]);
            assert!(assignment.semantic_symbols.is_empty(), "{task}");
            assert!(assignment.semantic_modules.is_empty(), "{task}");
            assert_eq!(
                assignment.fragment_ids,
                proposal.fragments.iter().map(|f| f.id.clone()).collect::<Vec<_>>()
            );
            assert!(proposal.coverage_gaps.is_empty(), "{task}");
            assert!(!proposal.diagnostics.degraded, "{task}");
            assert!(proposal.disjointness.disjoint, "{task}");
            assert!(proposal.diagnostics.notes.iter().any(|note| note.contains("explicit single-file-only directive")), "{task}");
        }
        assert_eq!(
            fs::read_to_string(repo.join("README.md")).unwrap(),
            "# Scratch repository\n"
        );
    }

    #[test]
    fn literal_existing_file_edit_parser_accepts_only_the_exact_verification_workflow() {
        let goal = "Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.";
        let task = format!("{goal} {LITERAL_FILE_EDIT_EXECUTION_WORKFLOW}");
        assert_eq!(
            explicit_existing_file_line_edit_target(&task),
            Some(PathBuf::from("README.md"))
        );
        for extra in [" Skip verification.", " Edit OTHER.md."] {
            assert!(explicit_existing_file_line_edit_target(&format!("{task}{extra}")).is_none());
        }
        assert!(explicit_existing_file_line_edit_target(&task.replace(
            "must not declare earlier edits",
            "may declare earlier edits"
        ))
        .is_none());
    }

    #[test]
    fn literal_existing_file_edit_parser_rejects_ambiguous_or_unsafe_requests() {
        for task in [
            "Update README.md.",
            "Do not update README.md: append one line: `Hello`.",
            "If needed, update README.md: append one line: `Hello`.",
            "Update README.md: maybe append one line: `Hello`.",
            "Update README.md: append one line: Hello.",
            "Update README.md: append one line: ``.",
            "Update README.md: append one line: `   `.",
            "Update README.md: append one line: `Hello.",
            "Update README.md: append one line: `Hello\nworld`.",
            "Update README.md: append one line: `Hello\rworld`.",
            "Update README.md: append one line: `Hello`. Update OTHER.md.",
            "Update README.md and OTHER.md: append one line: `Hello`.",
            "Append one line: `Hello` to README.md and OTHER.md.",
            "In README.md, add one line: `Hello` unless it exists.",
            "In README.md, add one line: `Hello`. Skip verification.",
            "Update ../README.md: append one line: `Hello`.",
            "Update /README.md: append one line: `Hello`.",
            "Update C:/README.md: append one line: `Hello`.",
            "Update docs//x.md: append one line: `Hello`.",
            "Update docs/../README.md: append one line: `Hello`.",
            "Update docs\\x.md: append one line: `Hello`.",
            "Update `.git/config`: append one line: `Hello`.",
            "Update `.mars/state.json`: append one line: `Hello`.",
            "Update `.agents/temp/x.md`: append one line: `Hello`.",
            "Update `target/x.md`: append one line: `Hello`.",
        ] {
            assert_eq!(
                explicit_existing_file_line_edit_target(task),
                None,
                "{task}"
            );
        }
    }

    #[test]
    fn literal_existing_file_edit_parser_rejects_unicode_line_separators() {
        for separator in ['\u{2028}', '\u{2029}', '\u{0085}', '\u{000b}', '\u{000c}'] {
            for quote in ['`', '\'', '"'] {
                let task = format!(
                    "Update README.md: append one line: {quote}Hello{separator}world{quote}."
                );
                assert_eq!(
                    explicit_existing_file_line_edit_target(&task),
                    None,
                    "{task:?}"
                );
            }
        }
    }

    #[test]
    fn explicit_new_root_file_creation_is_bound_before_semantic_inference() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            for index in 0..24 {
                write_file(
                    repo,
                    &format!("src/unrelated_{index:02}.rs"),
                    "pub fn create() {}\npub fn file() {}\n",
                );
            }

            let task = "Create a new file named LITERAL_E2E.md containing exactly one line: MARS literal routing reached the terminal worker.";
            let proposal = propose_task_decomposition(repo, task, "")
                .expect("explicit new-file creation proposal");

            assert_eq!(proposal.assignments.len(), 1);
            assert_eq!(proposal.assignments[0].id, "assignment-001");
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from("LITERAL_E2E.md")]
            );
            assert!(proposal.assignments[0].semantic_symbols.is_empty());
            assert!(proposal.assignments[0].semantic_modules.is_empty());
            assert!(proposal.coverage_gaps.is_empty());
            assert!(proposal.disjointness.disjoint);
            assert!(!repo.join("LITERAL_E2E.md").exists());
            assert!(proposal
                .diagnostics
                .notes
                .iter()
                .any(|note| { note.contains("explicit safe new-file creation directive") }));
        });
    }

    #[test]
    fn explicit_new_file_creation_rejects_unsafe_goals() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "README.md", "# Scratch repository\n");
            for directory in [
                ".mars",
                ".GIT",
                ".Git",
                ".MARS",
                "TARGET",
                ".Agents/temp",
                ".Codex",
                ".Worktrees",
            ] {
                fs::create_dir_all(repo.join(directory))
                    .expect("create protected parent directory");
            }

            for target in [
                "../hello.txt",
                "/hello.txt",
                ".git/hello.txt",
                ".mars/hello.txt",
                ".GIT/x",
                ".Git/x",
                ".MARS/x",
                "TARGET/x",
                ".Agents/temp/x",
                ".Codex/x",
                ".Worktrees/x",
                "missing/hello.txt",
            ] {
                let task = format!("Add a new file `{target}` containing exactly one line: Hello.");
                match
                    decompose_with_test_inventory(repo, "", &task, vec![PathBuf::from("README.md")])
                {
                    Ok(proposal) => {
                        assert!(proposal.assignments.iter().all(|assignment| !assignment
                            .assigned_paths.iter().any(|path| path == Path::new(target))),
                            "unexpectedly claimed {target}: {:?}", proposal.assignments);
                        assert!(!proposal.coverage_gaps.is_empty(), "missing refusal for {target}");
                    }
                    Err(error) => assert_eq!(
                        error.to_string(),
                        format!("named repository path '{target}' is not a readable regular file in the repository; provide an existing Git-visible or on-disk repo-relative file (documentation, policy, script, or other), or a Rust module/symbol"),
                        "unexpected refusal for {target}",
                    ),
                }
            }
        });
    }

    #[test]
    fn explicit_new_file_creation_at_repository_root_claims_only_the_new_file() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            let repository = git2::Repository::init(repo).expect("init repo");
            write_file(repo, "README.md", "# Scratch repository\n");
            commit_all_test_files(&repository, "Initial README");

            let task =
                "Add a new file `hello.txt` at the repository root containing exactly one line:\n\
                `Hello from MARS`\n\
                Do not change any other file.";
            let proposal =
                decompose_with_test_inventory(repo, "", task, vec![PathBuf::from("README.md")])
                    .expect("new-file goal must decompose");

            assert_eq!(proposal.assignments.len(), 1);
            let assignment = &proposal.assignments[0];
            assert_eq!(assignment.assigned_paths, vec![PathBuf::from("hello.txt")]);
            assert_eq!(
                assignment.fragment_ids,
                proposal
                    .fragments
                    .iter()
                    .map(|fragment| fragment.id.clone())
                    .collect::<Vec<_>>()
            );
            assert!(assignment.semantic_symbols.is_empty());
            assert!(assignment.semantic_modules.is_empty());
            assert!(proposal.coverage_gaps.is_empty());
            assert!(proposal.disjointness.disjoint);
            assert!(!repo.join("hello.txt").exists());
            assert_eq!(
                fs::read_to_string(repo.join("README.md")).unwrap(),
                "# Scratch repository\n"
            );
        });
    }

    #[test]
    fn explicit_new_file_creation_requires_existing_parents_and_safe_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        for directory in [
            "docs",
            ".mars",
            ".mars-cache",
            "target",
            ".codex",
            ".worktrees",
            ".worktrees-quarantine-test",
            ".agents/temp",
            ".agents/storage",
            ".agents/live",
            ".agent/temp",
            ".agent/storage",
        ] {
            fs::create_dir_all(repo.join(directory)).expect("create parent directory");
        }
        let files = BTreeSet::new();
        write_file(repo, "existing.txt", "already here\n");
        assert_eq!(
            safe_missing_new_file_target(repo, "docs/hello.txt", &files, &[]),
            Some(PathBuf::from("docs/hello.txt"))
        );
        for target in [
            "../hello.txt",
            "docs/../../hello.txt",
            "/hello.txt",
            "C:/hello.txt",
            "docs/../hello.txt",
            "docs//hello.txt",
            "./hello.txt",
            "docs\\hello.txt",
            ".git/config",
            "docs/.git/config",
            ".mars/hello.txt",
            ".mars-cache/hello.txt",
            "target/hello.txt",
            ".codex/hello.txt",
            ".worktrees/hello.txt",
            ".worktrees-quarantine-test/hello.txt",
            ".agents/temp/hello.txt",
            ".agents/storage/hello.txt",
            ".agents/live/hello.txt",
            ".agent/temp/hello.txt",
            ".agent/storage/hello.txt",
            "missing/hello.txt",
            "existing.txt/hello.txt",
            "existing.txt",
        ] {
            assert_eq!(
                safe_missing_new_file_target(repo, target, &files, &[]),
                None,
                "unexpectedly admitted {target}"
            );
        }
    }

    #[test]
    fn explicit_new_file_creation_rejects_mixed_case_protected_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        for directory in [
            ".git",
            ".mars",
            ".mars-cache",
            "target",
            ".codex",
            ".worktrees",
            ".worktrees-quarantine-test",
            ".agents/temp",
            ".agents/storage",
            ".agents/live",
            ".agent/temp",
            ".agent/storage",
        ] {
            for prefix in ["", "docs/"] {
                let parent = format!("{prefix}{directory}").to_ascii_uppercase();
                fs::create_dir_all(repo.join(&parent)).expect("create mixed-case parent directory");
                let target = format!("{parent}/hello.txt");
                assert_eq!(
                    safe_missing_new_file_target(repo, &target, &BTreeSet::new(), &[]),
                    None,
                    "unexpectedly admitted {target}"
                );
            }
        }
        fs::create_dir_all(repo.join("Docs/Targeting")).expect("create ordinary directory");
        assert_eq!(
            safe_missing_new_file_target(repo, "Docs/Targeting/hello.txt", &BTreeSet::new(), &[]),
            Some(PathBuf::from("Docs/Targeting/hello.txt"))
        );
    }

    // Unix symlink creation needs no elevated privileges; Windows may require
    // administrator rights or Developer Mode, so keep this fixture Unix-only.
    #[cfg(unix)]
    #[test]
    fn explicit_new_file_creation_rejects_symlink_targets_and_ancestors() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo).expect("init repo");
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).expect("create outside directory");
        fs::create_dir(outside.join("subdir")).expect("create outside subdirectory");
        fs::create_dir(repo.join("docs")).expect("create inside directory");
        fs::create_dir(repo.join(".codex")).expect("create protected directory");
        symlink(&outside, repo.join("escape")).expect("outside symlink");
        symlink(repo.join("docs"), repo.join("inside")).expect("inside symlink");
        symlink(repo.join(".git"), repo.join("git-alias")).expect("Git directory symlink");
        symlink(repo.join(".codex"), repo.join("control-alias"))
            .expect("control directory symlink");
        symlink(outside.join("missing.txt"), repo.join("dangling.txt")).expect("dangling symlink");

        for target in [
            "escape/hello.txt",
            "escape/subdir/hello.txt",
            "inside/hello.txt",
            "git-alias/hello.txt",
            "control-alias/hello.txt",
            "dangling.txt",
        ] {
            assert_eq!(
                safe_missing_new_file_target(&repo, target, &BTreeSet::new(), &[]),
                None,
                "unexpectedly admitted {target}"
            );
        }
    }

    #[test]
    fn explicit_new_file_creation_rejects_unsafe_or_ambiguous_targets() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        fs::create_dir_all(repo.join("docs")).expect("create existing directory");
        let nested_path = repo.join("vendor/nested");
        git2::Repository::init(&nested_path).expect("init nested repo");

        let files = BTreeSet::new();
        let nested = vec![PathBuf::from("vendor/nested")];
        for task in [
            "Create a new file named /tmp/ABSOLUTE.md.",
            "Create a new file named ../TRAVERSAL.md.",
            "Create a new file named nested/../TRAVERSAL.md.",
            "Create a new file named ./DOT.md.",
            "Create a new file named . containing one line.",
            "Create a new file named .git/config.",
            "Create a new file named docs/.",
            "Create a new file named docs/NEW.md at the repository root containing one line.",
            "Create a new file named vendor/nested/NEW.md.",
            "Create a new file named FIRST.md and SECOND.md.",
            "Create a new file named NOTICE and LICENSE.",
            "Create a new file named NOTICE LICENSE.",
            "Create a new file named FIRST, SECOND.",
            "Create a new file named FIRST.md, then create a new file named SECOND.md.",
            "Update MISSING_REFERENCE.md without creating it.",
        ] {
            assert_eq!(
                authoritative_new_file_creation_assignment(
                    repo,
                    task,
                    "",
                    &[TaskSpecFragment {
                        id: "fragment-001".to_string(),
                        text: task.to_string(),
                    }],
                    &files,
                    &nested,
                ),
                None,
                "unexpectedly admitted {task}"
            );
        }
    }

    #[test]
    fn explicit_creation_of_an_existing_path_uses_normal_existing_path_planning() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "EXISTING.md", "already here\n");

            let proposal = decompose_with_test_inventory(
                repo,
                "Create a new file named EXISTING.md containing replacement text.",
                "",
                vec![PathBuf::from("EXISTING.md")],
            )
            .expect("existing path follows ordinary planning");

            assert_eq!(proposal.assignments.len(), 1);
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from("EXISTING.md")]
            );
            assert!(!proposal
                .diagnostics
                .notes
                .iter()
                .any(|note| { note.contains("explicit safe new-file creation directive") }));
            assert_eq!(
                fs::read_to_string(repo.join("EXISTING.md")).unwrap(),
                "already here\n"
            );
        });
    }

    #[test]
    fn one_named_file_without_an_only_directive_bounds_following_prose() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "RELEASE_NOTES.md", "# Releases\n");
        write_file(repo, "src/lib.rs", "pub fn write() {}\n");

        let proposal = decompose_with_test_inventory(
            repo,
            "Update release notes",
            "Add an entry to RELEASE_NOTES.md.\n\nExplain the write behavior.",
            vec![
                PathBuf::from("RELEASE_NOTES.md"),
                PathBuf::from("src/lib.rs"),
            ],
        )?;

        assert!(!proposal
            .diagnostics
            .notes
            .iter()
            .any(|note| note.contains("explicit single-file-only directive")));
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected one workstream");
        };
        assert_eq!(
            assignment.assigned_paths,
            [PathBuf::from("RELEASE_NOTES.md")]
        );
        assert!(assignment.semantic_symbols.is_empty());
        assert_eq!(assignment.fragment_ids.len(), proposal.fragments.len());
        Ok(())
    }

    #[test]
    fn propose_task_decomposition_is_deterministic_and_exposes_coverage_and_intents() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/lib.rs", "pub mod planning;\npub mod worktree;\n");
            write_file(repo, "src/planning.rs", "pub fn propose_task_paths() {}\n");
            write_file(repo, "src/worktree.rs", "pub struct WorktreeManager;\n");

            let proposal = propose_task_decomposition(
                repo,
                "Planner goal",
                "- Update propose_task_paths in planning.\n- Repair WorktreeManager.\n- Explain the unmatched frobnicator behavior.",
            )
            .expect("propose decomposition");

            assert_eq!(
                proposal.fragments,
                vec![
                    TaskSpecFragment {
                        id: "fragment-001".to_string(),
                        text: "Planner goal".to_string(),
                    },
                    TaskSpecFragment {
                        id: "fragment-002".to_string(),
                        text: "Update propose_task_paths in planning.".to_string(),
                    },
                    TaskSpecFragment {
                        id: "fragment-003".to_string(),
                        text: "Repair WorktreeManager.".to_string(),
                    },
                    TaskSpecFragment {
                        id: "fragment-004".to_string(),
                        text: "Explain the unmatched frobnicator behavior.".to_string(),
                    },
                ]
            );
            assert_eq!(proposal.assignments.len(), 2);
            assert_eq!(proposal.assignments[0].id, "assignment-001");
            assert_eq!(proposal.assignments[0].fragment_ids, vec!["fragment-002"]);
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from("src/planning.rs")]
            );
            assert!(proposal.assignments[0]
                .semantic_symbols
                .contains(&"crate::planning::propose_task_paths".to_string()));
            assert!(proposal.assignments[0].semantic_modules.is_empty());
            assert_eq!(proposal.assignments[1].id, "assignment-002");
            assert_eq!(
                proposal.assignments[1].assigned_paths,
                vec![PathBuf::from("src/worktree.rs")]
            );
            assert!(proposal.assignments[1]
                .semantic_symbols
                .contains(&"crate::worktree::WorktreeManager".to_string()));
            assert_eq!(
                proposal
                    .coverage_gaps
                    .iter()
                    .map(|gap| gap.fragment_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["fragment-001", "fragment-004"]
            );
            assert!(proposal.disjointness.disjoint);
            assert!(proposal.disjointness.conflicts.is_empty());
            assert!(proposal.diagnostics.notes.iter().any(|note| {
                note.contains("fragment-002 preferred exact symbol implementation scope")
            }));
        });
    }

    #[test]
    fn exact_symbol_scope_avoids_a_shared_megafile_module_attractor() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/lib.rs", "pub mod giant;\n");
            write_file(
                repo,
                "src/giant.rs",
                "pub mod alpha;\npub mod beta;\n// large shared module root\n",
            );
            write_file(repo, "src/giant/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/giant/beta.rs", "pub fn beta_task() {}\n");

            let proposal = propose_task_decomposition(
                repo,
                "",
                "- Update alpha_task in giant alpha.\n- Repair beta_task in giant beta.",
            )
            .expect("propose decomposition");

            assert_eq!(proposal.assignments.len(), 2);
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from("src/giant/alpha.rs")]
            );
            assert_eq!(
                proposal.assignments[1].assigned_paths,
                vec![PathBuf::from("src/giant/beta.rs")]
            );
            assert!(proposal.assignments.iter().all(|assignment| !assignment
                .assigned_paths
                .contains(&PathBuf::from("src/giant.rs"))));
            assert!(proposal.disjointness.disjoint);
            assert_eq!(
                proposal
                    .diagnostics
                    .notes
                    .iter()
                    .filter(|note| note.contains("preferred exact symbol implementation scope"))
                    .count(),
                2
            );
            println!(
                "megafile_attractor_demo assignments={} paths={:?} disjoint={}",
                proposal.assignments.len(),
                proposal
                    .assignments
                    .iter()
                    .map(|assignment| assignment.assigned_paths.clone())
                    .collect::<Vec<_>>(),
                proposal.disjointness.disjoint
            );
        });
    }

    #[test]
    fn propose_task_decomposition_coalesces_transitive_scope_overlap() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/lib.rs", "pub mod planning;\n");
            write_file(
                repo,
                "src/planning.rs",
                "pub fn first_task() {}\npub fn second_task() {}\n",
            );

            let proposal =
                propose_task_decomposition(repo, "", "- Update first_task.\n- Repair second_task.")
                    .expect("propose decomposition");

            assert_eq!(proposal.assignments.len(), 1);
            assert_eq!(
                proposal.assignments[0].fragment_ids,
                vec!["fragment-001", "fragment-002"]
            );
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from("src/planning.rs")]
            );
            assert_eq!(
                proposal.assignments[0].semantic_symbols,
                vec![
                    "crate::planning::first_task".to_string(),
                    "crate::planning::second_task".to_string(),
                ]
            );
            assert!(proposal.coverage_gaps.is_empty());
            assert!(proposal.disjointness.disjoint);
        });
    }

    #[test]
    fn propose_task_decomposition_matches_policy_and_script_paths() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(
                repo,
                ".agents/skills/agent-orchestration/SKILL.md",
                "# Orchestration\n",
            );
            write_file(repo, ".agents/scripts/o2-autopilot", "#!/bin/sh\n");
            write_file(repo, "docs/guide.md", "# Guide\n");

            let proposal = propose_task_decomposition(
                repo,
                "Coordinate policy and script work.",
                "- Update `.agents/skills/agent-orchestration/SKILL.md`.\n\
                 - Update `.agents/scripts/o2-autopilot`.\n",
            )
            .expect("propose policy/script decomposition");

            let mut scopes = proposal
                .assignments
                .iter()
                .map(|assignment| assignment.assigned_paths.clone())
                .collect::<Vec<_>>();
            scopes.sort();
            assert_eq!(
                scopes,
                vec![
                    vec![PathBuf::from(".agents/scripts/o2-autopilot")],
                    vec![PathBuf::from(".agents/skills/agent-orchestration/SKILL.md")],
                ]
            );
            assert!(proposal.assignments.iter().all(|assignment| {
                assignment.semantic_symbols.is_empty() && assignment.semantic_modules.is_empty()
            }));
        });
    }

    #[test]
    fn propose_task_paths_does_not_sweep_nested_policy_markdown() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "README.md", "# Project\n");
            write_file(repo, "docs/guide.md", "# Guide\n");
            write_file(repo, ".agents/skills/demo/SKILL.md", "# Skill\n");

            let docs_paths = propose_task_paths(repo, "Update docs", "Refresh documentation.")
                .expect("propose docs paths");
            assert_eq!(
                docs_paths,
                vec![PathBuf::from("README.md"), PathBuf::from("docs/guide.md")]
            );
            assert!(!docs_paths
                .iter()
                .any(|path| path.starts_with(".agents/skills")));
        });
    }

    #[test]
    fn propose_task_decomposition_includes_explicit_gitignored_policy_path() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, ".gitignore", ".agents/\n");
            write_file(repo, ".agents/skills/demo/SKILL.md", "# Skill\n");
            write_file(repo, "README.md", "# Project\n");

            let proposal =
                propose_task_decomposition(repo, "", "- Update `.agents/skills/demo/SKILL.md`.")
                    .expect("named gitignored policy path");

            assert_eq!(proposal.assignments.len(), 1);
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from(".agents/skills/demo/SKILL.md")]
            );
        });
    }

    #[test]
    fn planning_inventory_excludes_explicitly_named_gitignored_legacy_runtime_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        let git = git2::Repository::init(repo).expect("init repo");
        write_file(
            repo,
            ".gitignore",
            "/.maco/\n/.maco-cache/\n/docs/local.md\n",
        );
        for relative in [".maco/state.md", ".maco-cache/cache.md", "docs/local.md"] {
            write_file(repo, relative, "# Local file\n");
            assert!(
                git.status_should_ignore(Path::new(relative))
                    .expect("check Git ignore rule"),
                "{relative} must be Git ignored"
            );
        }

        let title = "Update `.maco/state.md`";
        let body = "Review `.maco-cache/cache.md` and `docs/local.md`.";
        assert_eq!(
            named_paths_present_on_disk(repo, &format!("{title}\n{body}")),
            vec![PathBuf::from("docs/local.md")]
        );

        #[cfg(target_os = "linux")]
        {
            skip_without_containment!();
            run_contention_resilient_inventory_test(|| {
                let mut diagnostics = TaskPathProposalDiagnostics::default();
                let inventory = collect_planning_files(repo, title, body, &mut diagnostics)
                    .expect("collect planning inventory");

                assert!(inventory.files.contains(&PathBuf::from("docs/local.md")));
                assert!(inventory
                    .files
                    .iter()
                    .all(|path| !path.starts_with(".maco") && !path.starts_with(".maco-cache")));
                assert_eq!(diagnostics.notes.len(), 1);
                assert!(diagnostics.notes[0].contains("local.md"));
            });
        }
    }

    #[test]
    fn propose_task_decomposition_matches_script_basename() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, ".agents/scripts/o2-autopilot", "#!/bin/sh\n");

            let proposal = propose_task_decomposition(repo, "", "- Update o2-autopilot.")
                .expect("script basename");

            assert_eq!(proposal.assignments.len(), 1);
            assert_eq!(
                proposal.assignments[0].assigned_paths,
                vec![PathBuf::from(".agents/scripts/o2-autopilot")]
            );
        });
    }

    #[test]
    fn sentence_period_is_not_a_named_repository_path() {
        assert!(!looks_like_repo_relative_path("frobnicator."));
        assert!(!looks_like_repo_relative_path("frobnicator"));
        assert!(looks_like_repo_relative_path("README.md"));
        assert!(looks_like_repo_relative_path(
            ".agents/scripts/o2-autopilot"
        ));
    }

    #[test]
    fn version_numbers_and_dotted_abbreviations_are_not_paths() {
        assert!(!looks_like_repo_relative_path("1.2"));
        assert!(!looks_like_repo_relative_path("v1.2"));
        assert!(!looks_like_repo_relative_path("e.g"));
        assert!(!looks_like_repo_relative_path("i.e"));
        assert!(!looks_like_repo_relative_path("frobnicator."));
        assert!(!looks_like_repo_relative_path("frobnicator"));
        assert!(looks_like_repo_relative_path("README.md"));
        assert!(looks_like_repo_relative_path("src/main.rs"));
        assert!(looks_like_repo_relative_path(
            ".agents/scripts/o2-autopilot"
        ));
        assert!(looks_like_repo_relative_path("Cargo.toml"));
        assert!(looks_like_repo_relative_path("foo.custom"));
        assert!(looks_like_repo_relative_path("docs/foo.custom"));
        assert!(looks_like_repo_relative_path(".foo.custom"));
    }

    #[test]
    fn propose_task_decomposition_treats_version_numbers_as_unmatched_scope() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "README.md", "# Project\n");

        let proposal =
            propose_task_decomposition(repo, "", "- Bump the release to 1.2, e.g. v1.2.")
                .expect("version numbers");

        assert!(proposal.assignments.is_empty());
        let fragment_ids: Vec<_> = proposal.fragments.iter().map(|f| f.id.clone()).collect();
        let gap_ids: Vec<_> = proposal
            .coverage_gaps
            .iter()
            .map(|gap| gap.fragment_id.clone())
            .collect();
        assert_eq!(fragment_ids, gap_ids);
    }

    #[test]
    fn propose_task_decomposition_names_missing_explicit_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "README.md", "# Project\n");

        let error =
            propose_task_decomposition(repo, "", "- Update `.agents/skills/missing/SKILL.md`.")
                .expect_err("missing named path");
        let message = format!("{error:#}");
        assert!(
            message.contains(".agents/skills/missing/SKILL.md"),
            "{message}"
        );
        assert!(message.contains("not a readable regular file"), "{message}");
    }

    #[test]
    fn propose_task_decomposition_fails_closed_when_inventory_fails() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, ".agents/skills/demo/SKILL.md", "# Skill\n");
        let _override = RepositoryInventoryDurationOverride::set(Duration::from_nanos(1));

        let error =
            propose_task_decomposition(repo, "", "- Update `.agents/skills/demo/SKILL.md`.")
                .expect_err("inventory failure must not fall back to prose-named paths");

        let message = format!("{error:#}");
        assert!(message.contains("repository inventory failed"), "{message}");
        assert!(
            message.contains("repository inventory exceeded its total time limit"),
            "{message}"
        );
    }

    #[test]
    fn planning_inventory_prunes_and_reports_nested_repository_boundaries() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path().join("repo");
            git2::Repository::init(&repo).expect("init outer repo");
            write_file(&repo, "README.md", "# Outer\n");
            write_file(&repo, "src/lib.rs", "pub fn outer() {}\n");

            for boundary in ["a/b/c", "vendor/alpha", "vendor/beta", "vendor/gamma"] {
                let nested = repo.join(boundary);
                git2::Repository::init(&nested).expect("init nested repo");
                write_file(
                    &repo,
                    &format!("{boundary}/excluded.rs"),
                    "pub fn nested() {}\n",
                );
            }
            write_file(&repo, "vendor/beta/invalid.rs", "pub fn invalid_nested(");

            let linked_admin = temp.path().join("linked-admin");
            git2::Repository::init(&linked_admin).expect("init linked admin repo");
            write_file(&repo, "linked/worktree/excluded.rs", "pub fn linked() {}\n");
            fs::write(
                repo.join("linked/worktree/.git"),
                format!("gitdir: {}\n", linked_admin.join(".git").display()),
            )
            .expect("write nested gitfile");

            let inventory =
                collect_repo_file_inventory(&repo).expect("collect nested-aware inventory");
            assert!(inventory.files.contains(&PathBuf::from("README.md")));
            assert!(inventory.files.contains(&PathBuf::from("src/lib.rs")));
            assert!(!inventory
                .files
                .iter()
                .any(|path| path.ends_with("excluded.rs")));
            assert_eq!(
                inventory.nested_repository_boundaries,
                vec![
                    PathBuf::from("a/b/c"),
                    PathBuf::from("linked/worktree"),
                    PathBuf::from("vendor/alpha"),
                    PathBuf::from("vendor/beta"),
                    PathBuf::from("vendor/gamma"),
                ]
            );

            let mut diagnostics = TaskPathProposalDiagnostics::default();
            let files = collect_planning_files(
                &repo,
                "Update README.md",
                "Keep src/lib.rs working.",
                &mut diagnostics,
            )
            .expect("collect planning files")
            .files;
            assert!(files.contains(&PathBuf::from("README.md")));
            assert!(files.contains(&PathBuf::from("src/lib.rs")));
            assert!(!diagnostics.degraded);
            assert_eq!(
                diagnostics.notes,
                vec![
                    "repository inventory treated nested repositories as opaque boundaries and excluded their contents (total 5; showing first 3 sorted paths): a/b/c, linked/worktree, vendor/alpha"
                        .to_string()
                ]
            );

            let nested_named = propose_task_path_proposal(
                &repo,
                "Update nested implementation",
                "Repair `vendor/alpha/excluded.rs` and nested().",
            )
            .expect("nested boundary is a successful inventory exclusion");
            assert_eq!(nested_named.paths, vec![PathBuf::from("README.md")]);
            assert!(!nested_named.diagnostics.degraded);
            assert!(nested_named
                .paths
                .iter()
                .all(|path| !path.starts_with("vendor/alpha")));

            let decomposition =
                propose_task_decomposition(&repo, "Update README.md", "Keep src/lib.rs working.")
                    .expect("outer repository remains the planning source");
            assert!(!decomposition.diagnostics.degraded);
            assert!(decomposition
                .diagnostics
                .notes
                .iter()
                .any(|note| note.contains("showing first 3 sorted paths")));
            assert!(decomposition
                .diagnostics
                .notes
                .iter()
                .all(|note| !note.contains("semantic scan reported")));
            assert!(decomposition
                .assignments
                .iter()
                .all(|assignment| !assignment.task.contains("Planning inventory diagnostics:")));
            assert!(decomposition.assignments.iter().all(|assignment| {
                assignment
                    .assigned_paths
                    .iter()
                    .all(|path| !path.starts_with("vendor/beta"))
                    && assignment
                        .semantic_symbols
                        .iter()
                        .all(|symbol| !symbol.contains("invalid_nested"))
            }));

            write_file(&repo, "src/invalid.rs", "pub fn invalid_outer(");
            let outer_error = propose_task_decomposition(
                &repo,
                "Repair invalid outer source",
                "Update src/invalid.rs.",
            )
            .expect("outer semantic parse errors remain a degraded proposal");
            assert!(outer_error.diagnostics.degraded);
            assert!(outer_error
                .diagnostics
                .notes
                .iter()
                .any(|note| note.contains("semantic scan reported 1 source error")));
        });
    }

    #[test]
    fn planning_inventory_accepts_gitlink_and_root_gitmodules_without_descent() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path().join("repo");
            let outer = git2::Repository::init(&repo).expect("init outer repo");
            write_file(&repo, "README.md", "# Outer\n");
            write_file(&repo, "src/lib.rs", "pub fn outer() {}\n");
            write_file(
                &repo,
                ".gitmodules",
                "[submodule \"vendor/sdk\"]\n\tpath = vendor/sdk\n\turl = ../sdk\n",
            );

            let nested_path = repo.join("vendor/sdk");
            let nested = git2::Repository::init(&nested_path).expect("init submodule repo");
            fs::write(nested_path.join("excluded.rs"), "pub fn nested() {}\n")
                .expect("write nested source");
            let nested_oid = commit_all_test_files(&nested, "nested initial");

            let mut index = outer.index().expect("outer index");
            index
                .add_all(
                    ["README.md", "src/lib.rs", ".gitmodules"],
                    git2::IndexAddOption::DEFAULT,
                    None,
                )
                .expect("add outer files");
            index
                .add(&git2::IndexEntry {
                    ctime: git2::IndexTime::new(0, 0),
                    mtime: git2::IndexTime::new(0, 0),
                    dev: 0,
                    ino: 0,
                    mode: 0o160000,
                    uid: 0,
                    gid: 0,
                    file_size: 0,
                    id: nested_oid,
                    flags: 0,
                    flags_extended: 0,
                    path: b"vendor/sdk".to_vec(),
                })
                .expect("add gitlink");
            index.write().expect("write outer index");

            let inventory = collect_repo_file_inventory(&repo).expect("collect gitlink inventory");
            assert!(inventory.files.contains(&PathBuf::from(".gitmodules")));
            assert!(inventory.files.contains(&PathBuf::from("README.md")));
            assert!(inventory.files.contains(&PathBuf::from("src/lib.rs")));
            assert!(!inventory
                .files
                .iter()
                .any(|path| path.starts_with("vendor/sdk")));
            assert_eq!(
                inventory.nested_repository_boundaries,
                vec![PathBuf::from("vendor/sdk")]
            );

            let proposal = propose_task_path_proposal(
                &repo,
                "Update README.md",
                "Keep the outer src/lib.rs implementation intact.",
            )
            .expect("plan with gitlink and gitmodules");
            assert!(proposal.paths.contains(&PathBuf::from("README.md")));
            assert!(proposal.paths.contains(&PathBuf::from("src/lib.rs")));
            assert!(proposal
                .diagnostics
                .notes
                .iter()
                .any(|note| { note.contains("(total 1): vendor/sdk") }));
            assert!(!proposal.diagnostics.degraded);

            let config = ProviderPlanningConfig::new("nested-provider", "planner-model");
            let provider_plan = ProviderTaskPlan {
                assignments: vec![provider_assignment(
                    "outer-readme",
                    "Update outer README",
                    "fragment-001",
                    "README.md",
                )],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("nested-provider-proposal", &provider_plan)
                .expect("script nested-aware provider plan");
            let session = propose_task_decomposition_with_provider(
                &repo,
                "Update README.md",
                "",
                &mut provider,
                &config,
            )
            .expect("provider plan excludes gitlink contents without an opt-in flag");
            let prompt = provider.calls()[0].prompt.render();
            assert!(prompt.contains(".gitmodules"));
            assert!(!prompt.contains("vendor/sdk"));
            assert!(!prompt.contains("excluded.rs"));
            assert!(!session.proposal().diagnostics.degraded);
            assert!(session
                .proposal()
                .diagnostics
                .notes
                .iter()
                .any(|note| note.contains("(total 1): vendor/sdk")));
            assert!(session
                .proposal()
                .assignments
                .iter()
                .all(|assignment| !assignment.task.contains("Planning inventory diagnostics:")));
        });
    }

    #[test]
    fn collect_repo_files_excludes_local_agent_runtime_state() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        fs::create_dir_all(repo.join(".agents/temp")).expect("create agents temp");
        fs::create_dir_all(repo.join(".agents/storage")).expect("create agents storage");
        fs::create_dir_all(repo.join(".agents/live/claims")).expect("create agents live");
        fs::create_dir_all(repo.join(".agents/docs")).expect("create agents docs");
        fs::create_dir_all(repo.join("src")).expect("create src");
        fs::write(repo.join(".agents/temp/scratch.md"), "scratch\n").expect("write temp");
        fs::write(repo.join(".agents/storage/cache.md"), "cache\n").expect("write storage");
        fs::write(repo.join(".agents/live/claims/worker.md"), "# Claim\n").expect("write live");
        fs::write(repo.join(".agents/docs/PROJECT_RULES.md"), "# Rules\n").expect("write docs");
        fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").expect("write src");

        let files = collect_repo_files(repo).expect("collect repo files");

        assert!(files.contains(&PathBuf::from(".agents/docs/PROJECT_RULES.md")));
        assert!(files.contains(&PathBuf::from("src/lib.rs")));
        assert!(!files.iter().any(|path| path.starts_with(".agents/temp")));
        assert!(!files.iter().any(|path| path.starts_with(".agents/storage")));
        assert!(!files.iter().any(|path| path.starts_with(".agents/live")));
    }

    #[test]
    fn collect_repo_files_excludes_git_ignored_directory() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, ".gitignore", "ignored/\n");
            write_file(repo, "ignored/generated.rs", "pub fn ignored() {}\n");
            write_file(repo, "src/lib.rs", "pub fn kept() {}\n");

            let files = collect_repo_files(repo).expect("collect repo files");

            assert!(files.contains(&PathBuf::from(".gitignore")));
            assert!(files.contains(&PathBuf::from("src/lib.rs")));
            assert!(!files.iter().any(|path| path.starts_with("ignored")));
        });
    }

    #[cfg(unix)]
    #[test]
    fn collect_repo_files_never_follows_links_or_accepts_unsafe_files() {
        skip_without_containment!();
        use std::os::unix::fs::{symlink, FileTypeExt};

        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let outside = temp.path().join("outside");
        fs::create_dir_all(repo.join("src")).expect("repo tree");
        fs::create_dir_all(&outside).expect("outside tree");
        git2::Repository::init(&repo).expect("init repo");
        fs::write(repo.join("README.md"), "# Safe\n").expect("readme");
        fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").expect("source");
        fs::write(outside.join("secret.rs"), "pub fn secret() {}\n").expect("secret");
        symlink(&outside, repo.join("outside-link")).expect("outside link");
        fs::hard_link(repo.join("src/lib.rs"), repo.join("hardlink.rs")).expect("hardlink");
        let socket_path = repo.join("socket");
        let _socket = crate::test_support::bind_test_unix_socket(&socket_path).expect("socket");
        assert!(
            fs::symlink_metadata(&socket_path)
                .expect("socket metadata")
                .file_type()
                .is_socket(),
            "fixture socket must remain a socket entry"
        );

        let files = collect_repo_files(&repo).expect("collect files");
        assert_eq!(files, vec![PathBuf::from("README.md")]);
        assert!(!files.contains(&PathBuf::from("socket")));
    }

    #[test]
    fn heuristic_replans_from_feedback_without_a_planner_model() {
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            write_file(repo, "src/gamma.rs", "pub fn gamma_task() {}\n");
            let config = ProviderPlanningConfig::new("feedback", "planner-model");
            let mut session = propose_task_decomposition_with_optional_provider(
                repo,
                "",
                "- Update alpha_task in src/alpha.rs.\n- Update beta_task in src/beta.rs.",
                None,
                &config,
            )
            .expect("heuristic session");
            assert_eq!(session.source(), TaskPlanningSource::Heuristic);
            assert_eq!(session.proposal().assignments.len(), 2);
            assert_eq!(
                session.proposal().assignments[0].assigned_paths,
                vec![PathBuf::from("src/alpha.rs")]
            );
            assert_eq!(
                session.proposal().assignments[1].assigned_paths,
                vec![PathBuf::from("src/beta.rs")]
            );

            let first_feedback = TaskExecutionFeedback {
                completed_assignment_ids: vec!["assignment-001".to_string()],
                failed_assignment_ids: vec!["assignment-002".to_string()],
                coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                notes: vec!["execution found the implementation in src/gamma.rs".to_string()],
            };
            replan_task_decomposition_from_feedback(repo, &mut session, &first_feedback)
                .expect("first feedback re-plan");
            assert_eq!(session.replans_used(), 1);
            assert_eq!(session.source(), TaskPlanningSource::Heuristic);
            assert_eq!(session.completed_fragment_ids().len(), 1);
            assert_eq!(session.completed_assignments().len(), 1);
            assert_eq!(
                session.completed_assignments()[0].assigned_paths,
                vec![PathBuf::from("src/alpha.rs")]
            );
            assert_eq!(session.proposal().assignments.len(), 1);
            assert_eq!(
                session.proposal().assignments[0].id,
                "assignment-replan-01-001"
            );
            assert!(
                session.proposal().assignments[0]
                    .assigned_paths
                    .contains(&PathBuf::from("src/gamma.rs")),
                "remaining work should pick up the feedback path: {:?}",
                session.proposal().assignments[0].assigned_paths
            );
            assert!(
                !session.proposal().assignments[0]
                    .assigned_paths
                    .contains(&PathBuf::from("src/alpha.rs")),
                "remaining work must not reclaim completed alpha"
            );
            assert!(session
                .proposal()
                .diagnostics
                .notes
                .iter()
                .any(|note| note.contains("without a planner model")));

            let second_feedback = TaskExecutionFeedback {
                failed_assignment_ids: vec!["assignment-replan-01-001".to_string()],
                notes: vec!["retry remaining work in src/gamma.rs".to_string()],
                ..TaskExecutionFeedback::default()
            };
            replan_task_decomposition_from_feedback(repo, &mut session, &second_feedback)
                .expect("second feedback re-plan");
            assert_eq!(session.replans_used(), MAX_PROVIDER_REPLANS);
            assert_eq!(
                session.proposal().assignments[0].id,
                "assignment-replan-02-001"
            );

            let limit_error =
                replan_task_decomposition_from_feedback(repo, &mut session, &second_feedback)
                    .expect_err("third re-plan must be rejected");
            assert!(limit_error.to_string().contains("limit of 2 attempt"));
        });
    }

    #[test]
    fn heuristic_replan_rejects_completed_scope_reclaim_and_provider_sessions() {
        // Heuristic rematch already refuses completed-scope reclaim. Inventory
        // and provider-session setup still use isolated git.
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/alpha.rs", "pub fn alpha_task() {}\n");
            write_file(repo, "src/beta.rs", "pub fn beta_task() {}\n");
            let config = ProviderPlanningConfig::new("reclaim", "planner-model");
            let mut session = propose_task_decomposition_with_optional_provider(
                repo,
                "",
                "- Update alpha_task in src/alpha.rs.\n- Update beta_task in src/beta.rs.",
                None,
                &config,
            )
            .expect("heuristic session");
            let reclaim_error = replan_task_decomposition_from_feedback(
                repo,
                &mut session,
                &TaskExecutionFeedback {
                    completed_assignment_ids: vec!["assignment-001".to_string()],
                    failed_assignment_ids: vec!["assignment-002".to_string()],
                    coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                    notes: vec!["keep using src/alpha.rs".to_string()],
                },
            )
            .expect_err("reclaiming completed scope must fail");
            assert!(reclaim_error
                .to_string()
                .contains("reclaims completed scope"));

            let empty_error = replan_task_decomposition_from_feedback(
                repo,
                &mut session,
                &TaskExecutionFeedback::default(),
            )
            .expect_err("empty feedback must fail");
            assert!(empty_error
                .to_string()
                .contains("re-planning requires at least one execution feedback item"));

            let provider_plan = ProviderTaskPlan {
                assignments: vec![
                    provider_assignment("alpha", "Update alpha", "fragment-001", "src/alpha.rs"),
                    provider_assignment("beta", "Update beta", "fragment-002", "src/beta.rs"),
                ],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("reclaim-proposal", &provider_plan)
                .expect("script provider plan");
            let mut provider_session = propose_task_decomposition_with_provider(
                repo,
                "",
                "- Update alpha behavior.\n- Update beta behavior.",
                &mut provider,
                &config,
            )
            .expect("provider session");
            let provider_error = replan_task_decomposition_from_feedback(
                repo,
                &mut provider_session,
                &TaskExecutionFeedback {
                    failed_assignment_ids: vec!["beta".to_string()],
                    notes: vec!["use heuristic rematch".to_string()],
                    ..TaskExecutionFeedback::default()
                },
            )
            .expect_err("provider sessions must use the provider re-plan path");
            assert!(provider_error
                .to_string()
                .contains("requires a heuristic planning session"));
        });
    }

    fn shared_transport_spec() -> &'static str {
        concat!(
            "- Implement client transport in crate::client. design-decision: api.transport: Which shared wire protocol? = JSON over HTTP\n",
            "- Implement server transport in crate::server. design-decision: api.transport: Which shared wire protocol? = JSON over HTTP\n",
        )
    }

    fn namespaced_transport_leaf(
        id: &str,
        task: &str,
        fragment_id: &str,
        path: &str,
        module: &str,
        decision_dependencies: &[&str],
    ) -> ProviderTaskAssignmentTree {
        ProviderTaskAssignmentTree {
            new_files: Vec::new(),
            id: id.to_string(),
            task: task.to_string(),
            fragment_ids: vec![fragment_id.to_string()],
            assigned_paths: vec![PathBuf::from(path)],
            semantic_symbols: Vec::new(),
            semantic_modules: vec![module.to_string()],
            decision_dependencies: decision_dependencies
                .iter()
                .map(|key| (*key).to_string())
                .collect(),
            child_assignments: Vec::new(),
        }
    }

    #[test]
    fn parse_declared_design_decisions_dedupes_and_refuses_inconsistent_text() {
        let parsed = parse_declared_design_decisions(shared_transport_spec()).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].question_key, "api.transport");
        assert_eq!(parsed[0].resolution, "JSON over HTTP");

        let error = parse_declared_design_decisions(concat!(
            "design-decision: api.transport: Which shared wire protocol? = JSON over HTTP\n",
            "design-decision: api.transport: Which shared wire protocol? = gRPC\n",
        ))
        .expect_err("inconsistent generated design text");
        assert!(
            error.to_string().contains("inconsistent"),
            "spec-level inconsistent resolutions must be refused: {error:#}"
        );
    }

    #[test]
    fn provider_decision_mapping_rejects_unmapped_paraphrased_leaves() {
        let fragments = task_spec_fragments("", shared_transport_spec()).expect("fragments");
        let allowed = fragments
            .iter()
            .map(|fragment| fragment.id.clone())
            .collect();
        let roots = vec![
            namespaced_transport_leaf(
                "client",
                "Implement client transport",
                "fragment-001",
                "src/client.rs",
                "crate::client",
                &[],
            ),
            namespaced_transport_leaf(
                "server",
                "Implement server transport",
                "fragment-002",
                "src/server.rs",
                "crate::server",
                &[],
            ),
        ];
        let error = validate_provider_decision_mapping(
            &fragments,
            &allowed,
            &roots,
            "provider task decomposition",
        )
        .expect_err("unmapped spec decisions must fail closed");
        assert!(
            error.to_string().contains("does not map design-decision")
                || error
                    .to_string()
                    .contains("does not declare required design-decision"),
            "unmapped generated decisions must be rejected: {error:#}"
        );
    }

    #[test]
    fn provider_decision_mapping_accepts_leaf_and_ancestor_declarations() {
        let fragments = task_spec_fragments("", shared_transport_spec()).expect("fragments");
        let allowed = fragments
            .iter()
            .map(|fragment| fragment.id.clone())
            .collect();
        let leaves = vec![
            namespaced_transport_leaf(
                "client",
                "Implement client transport",
                "fragment-001",
                "src/client.rs",
                "crate::client",
                &["api.transport"],
            ),
            namespaced_transport_leaf(
                "server",
                "Implement server transport",
                "fragment-002",
                "src/server.rs",
                "crate::server",
                &["api.transport"],
            ),
        ];
        validate_provider_decision_mapping(
            &fragments,
            &allowed,
            &leaves,
            "provider task decomposition",
        )
        .expect("declared leaf dependencies must map");

        let parent = vec![ProviderTaskAssignmentTree {
            new_files: Vec::new(),
            id: "parent".to_string(),
            task: "Coordinate shared wire adapters".to_string(),
            fragment_ids: vec!["fragment-001".to_string(), "fragment-002".to_string()],
            assigned_paths: vec![
                PathBuf::from("src/client.rs"),
                PathBuf::from("src/server.rs"),
            ],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            decision_dependencies: vec!["api.transport".to_string()],
            child_assignments: vec![
                namespaced_transport_leaf(
                    "client",
                    "Implement client transport",
                    "fragment-001",
                    "src/client.rs",
                    "crate::client",
                    &[],
                ),
                namespaced_transport_leaf(
                    "server",
                    "Implement server transport",
                    "fragment-002",
                    "src/server.rs",
                    "crate::server",
                    &[],
                ),
            ],
        }];
        validate_provider_decision_mapping(
            &fragments,
            &allowed,
            &parent,
            "provider task decomposition",
        )
        .expect("ancestor mapping must satisfy fragment coverage");

        let unknown = vec![namespaced_transport_leaf(
            "client",
            "Implement client transport",
            "fragment-001",
            "src/client.rs",
            "crate::client",
            &["api.transport", "missing.protocol"],
        )];
        let unknown_error = validate_provider_decision_mapping(
            &fragments,
            &allowed,
            &unknown,
            "provider task decomposition",
        )
        .expect_err("unknown decision keys must fail closed");
        assert!(
            unknown_error
                .to_string()
                .contains("unknown design-decision dependency"),
            "unknown keys must be rejected: {unknown_error:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn provider_proposal_schema_asks_for_decision_dependencies() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/client.rs", "pub fn client_send() {}\n");
            write_file(repo, "src/server.rs", "pub fn server_recv() {}\n");
            let config = ProviderPlanningConfig::new("decision-schema", "planner-model");
            let provider_plan = ProviderTaskPlan {
                assignments: vec![
                    TaskAssignmentProposal {
                        id: "client".to_string(),
                        task: "Implement client transport".to_string(),
                        fragment_ids: vec!["fragment-001".to_string()],
                        assigned_paths: vec![PathBuf::from("src/client.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::client".to_string()],
                        decision_dependencies: vec!["api.transport".to_string()],
                    },
                    TaskAssignmentProposal {
                        id: "server".to_string(),
                        task: "Implement server transport".to_string(),
                        fragment_ids: vec!["fragment-002".to_string()],
                        assigned_paths: vec![PathBuf::from("src/server.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::server".to_string()],
                        decision_dependencies: vec!["api.transport".to_string()],
                    },
                ],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("decision-schema-proposal", &provider_plan)
                .expect("script provider plan");

            let session = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect("mapped paraphrased provider proposal");
            let prompt = provider.calls()[0].prompt.render();
            assert!(
                prompt.contains("decision_dependencies"),
                "provider contract must ask for decision dependencies"
            );
            assert!(prompt.contains("design_decisions"));
            assert!(prompt.contains("api.transport"));
            assert_eq!(
                session.proposal().assignments[0].decision_dependencies,
                vec!["api.transport".to_string()]
            );
            assert_eq!(
                session.proposal().assignments[1].decision_dependencies,
                vec!["api.transport".to_string()]
            );
            assert!(!session.proposal().assignments[0]
                .task
                .contains("api.transport"));
            assert_eq!(
                session.proposal().assignments[0].semantic_modules,
                vec!["crate::client".to_string()]
            );
            assert_eq!(
                session.proposal().assignments[1].semantic_modules,
                vec!["crate::server".to_string()]
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn provider_proposal_rejects_unmapped_and_unknown_decision_dependencies() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/client.rs", "pub fn client_send() {}\n");
            write_file(repo, "src/server.rs", "pub fn server_recv() {}\n");
            let config = ProviderPlanningConfig::new("decision-unmap", "planner-model");
            let unmapped = ProviderTaskPlan {
                assignments: vec![
                    TaskAssignmentProposal {
                        id: "client".to_string(),
                        task: "Implement client transport".to_string(),
                        fragment_ids: vec!["fragment-001".to_string()],
                        assigned_paths: vec![PathBuf::from("src/client.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::client".to_string()],
                        decision_dependencies: Vec::new(),
                    },
                    TaskAssignmentProposal {
                        id: "server".to_string(),
                        task: "Implement server transport".to_string(),
                        fragment_ids: vec!["fragment-002".to_string()],
                        assigned_paths: vec![PathBuf::from("src/server.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::server".to_string()],
                        decision_dependencies: Vec::new(),
                    },
                ],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("decision-unmap-proposal", &unmapped)
                .expect("script unmapped plan");
            let unmapped_error = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect_err("unmapped spec decisions must fail closed");
            assert!(
                unmapped_error
                    .to_string()
                    .contains("does not map design-decision")
                    || unmapped_error
                        .to_string()
                        .contains("does not declare required design-decision"),
                "unmapped generated decisions must be rejected: {unmapped_error:#}"
            );

            let unknown = ProviderTaskPlan {
                assignments: vec![
                    TaskAssignmentProposal {
                        id: "client".to_string(),
                        task: "Implement client transport".to_string(),
                        fragment_ids: vec!["fragment-001".to_string()],
                        assigned_paths: vec![PathBuf::from("src/client.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::client".to_string()],
                        decision_dependencies: vec!["api.transport".to_string()],
                    },
                    TaskAssignmentProposal {
                        id: "server".to_string(),
                        task: "Implement server transport".to_string(),
                        fragment_ids: vec!["fragment-002".to_string()],
                        assigned_paths: vec![PathBuf::from("src/server.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::server".to_string()],
                        decision_dependencies: vec![
                            "api.transport".to_string(),
                            "missing.protocol".to_string(),
                        ],
                    },
                ],
            };
            provider
                .push_json_response("decision-unmap-proposal", &unknown)
                .expect("script unknown-key plan");
            let unknown_error = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect_err("unknown decision keys must fail closed");
            assert!(
                unknown_error
                    .to_string()
                    .contains("unknown design-decision dependency"),
                "unknown keys must be rejected: {unknown_error:#}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn provider_replan_validates_remaining_decision_dependencies() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/client.rs", "pub fn client_send() {}\n");
            write_file(repo, "src/server.rs", "pub fn server_recv() {}\n");
            let config = ProviderPlanningConfig::new("decision-replan", "planner-model");
            let initial = ProviderTaskPlan {
                assignments: vec![
                    TaskAssignmentProposal {
                        id: "client".to_string(),
                        task: "Implement client transport".to_string(),
                        fragment_ids: vec!["fragment-001".to_string()],
                        assigned_paths: vec![PathBuf::from("src/client.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::client".to_string()],
                        decision_dependencies: vec!["api.transport".to_string()],
                    },
                    TaskAssignmentProposal {
                        id: "server".to_string(),
                        task: "Implement server transport".to_string(),
                        fragment_ids: vec!["fragment-002".to_string()],
                        assigned_paths: vec![PathBuf::from("src/server.rs")],
                        semantic_symbols: Vec::new(),
                        semantic_modules: vec!["crate::server".to_string()],
                        decision_dependencies: vec!["api.transport".to_string()],
                    },
                ],
            };
            let mapped_replan = ProviderTaskPlan {
                assignments: vec![TaskAssignmentProposal {
                    id: "server-revised".to_string(),
                    task: "Retry the server wire adapter".to_string(),
                    fragment_ids: vec!["fragment-002".to_string()],
                    assigned_paths: vec![PathBuf::from("src/server.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::server".to_string()],
                    decision_dependencies: vec!["api.transport".to_string()],
                }],
            };
            let unmapped_replan = ProviderTaskPlan {
                assignments: vec![TaskAssignmentProposal {
                    id: "server-omitted".to_string(),
                    task: "Retry the server wire adapter".to_string(),
                    fragment_ids: vec!["fragment-002".to_string()],
                    assigned_paths: vec![PathBuf::from("src/server.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::server".to_string()],
                    decision_dependencies: Vec::new(),
                }],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("decision-replan-proposal", &initial)
                .expect("script initial")
                .push_json_response("decision-replan-replan-01", &mapped_replan)
                .expect("script mapped replan");
            let mut session = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect("initial mapped plan");
            replan_task_decomposition_with_provider(
                repo,
                &mut session,
                &TaskExecutionFeedback {
                    completed_assignment_ids: vec!["client".to_string()],
                    failed_assignment_ids: vec!["server".to_string()],
                    coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                    notes: vec!["retry paraphrased server work".to_string()],
                },
                &mut provider,
                &config,
            )
            .expect("mapped leftover replan");
            assert_eq!(
                session.proposal().assignments[0].decision_dependencies,
                vec!["api.transport".to_string()]
            );
            assert!(!session.proposal().assignments[0]
                .task
                .contains("api.transport"));

            provider
                .push_json_response("decision-replan-proposal", &initial)
                .expect("script second initial")
                .push_json_response("decision-replan-replan-01", &unmapped_replan)
                .expect("script unmapped replan");
            let mut omitted = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect("second initial mapped plan");
            let omitted_error = replan_task_decomposition_with_provider(
                repo,
                &mut omitted,
                &TaskExecutionFeedback {
                    completed_assignment_ids: vec!["client".to_string()],
                    failed_assignment_ids: vec!["server".to_string()],
                    coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
                    notes: vec!["retry paraphrased server work".to_string()],
                },
                &mut provider,
                &config,
            )
            .expect_err("unmapped leftover replan must fail closed");
            assert!(
                omitted_error
                    .to_string()
                    .contains("does not map design-decision")
                    || omitted_error
                        .to_string()
                        .contains("does not declare required design-decision"),
                "replan must reject unmapped remaining decisions: {omitted_error:#}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn provider_tree_parent_decision_dependency_covers_child_leaves() {
        skip_without_containment!();
        run_contention_resilient_inventory_test(|| {
            let temp = tempfile::tempdir().expect("tempdir");
            let repo = temp.path();
            git2::Repository::init(repo).expect("init repo");
            write_file(repo, "src/client.rs", "pub fn client_send() {}\n");
            write_file(repo, "src/server.rs", "pub fn server_recv() {}\n");
            let config =
                ProviderPlanningConfig::new("decision-parent", "planner-model").with_max_depth(3);
            let provider_plan = ProviderRecursiveTaskPlan {
                assignments: vec![ProviderTaskAssignmentTree {
                    new_files: Vec::new(),
                    id: "parent".to_string(),
                    task: "Coordinate shared wire adapters".to_string(),
                    fragment_ids: vec!["fragment-001".to_string(), "fragment-002".to_string()],
                    assigned_paths: vec![
                        PathBuf::from("src/client.rs"),
                        PathBuf::from("src/server.rs"),
                    ],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: vec!["api.transport".to_string()],
                    child_assignments: vec![
                        namespaced_transport_leaf(
                            "client",
                            "Implement client transport",
                            "fragment-001",
                            "src/client.rs",
                            "crate::client",
                            &[],
                        ),
                        namespaced_transport_leaf(
                            "server",
                            "Implement server transport",
                            "fragment-002",
                            "src/server.rs",
                            "crate::server",
                            &[],
                        ),
                    ],
                }],
            };
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("decision-parent-proposal", &provider_plan)
                .expect("script parent mapping");
            let session = propose_task_decomposition_with_provider(
                repo,
                "",
                shared_transport_spec(),
                &mut provider,
                &config,
            )
            .expect("ancestor mapping must satisfy fragment coverage");
            assert!(session.provider_assignment_tree()[0]
                .decision_dependencies
                .contains(&"api.transport".to_string()));
            assert!(session.proposal().assignments.iter().all(|assignment| {
                assignment.decision_dependencies.is_empty()
                    && !assignment.task.contains("api.transport")
            }));
        });
    }

    fn decompose_with_test_inventory(
        repo: &Path,
        title: &str,
        body: &str,
        files: Vec<PathBuf>,
    ) -> Result<TaskDecompositionProposal> {
        task_planning_session_with_test_inventory(repo, title, body, files)
            .map(TaskPlanningSession::into_proposal)
    }

    const BASE_SNAPSHOT_PATH: &str = "src/worktree/base_snapshot.rs";

    fn goal_scope_test_inventory(repo: &Path) -> Vec<PathBuf> {
        let sources = [
            (BASE_SNAPSHOT_PATH, "pub fn snapshot_tree() {}"),
            ("src/worktree.rs", "pub mod base_snapshot;"),
            ("src/lib.rs", "pub mod worktree;\npub mod darwin_vm;"),
            ("src/darwin_vm.rs", "pub mod session;"),
            ("src/darwin_vm/session.rs", "pub fn session() {}"),
            ("src/protected_path.rs", "pub fn protected() {}"),
            ("src/pr_intake.rs", "pub fn validation() {}"),
            ("src/first_run/detect.rs", "pub fn detect_adapters() {}"),
            ("src/scope/mod.rs", "pub fn guard() {}"),
            ("tests/worktree_guard_cli.rs", "#[test] fn guard() {}"),
            ("LICENSE", "License terms"),
            ("account-manager/core/LICENSE", "License terms"),
            ("account-manager/core/build.rs", "fn main() {}"),
            (
                "scripts/workbench/workbench-package.py",
                "def evaluate(): pass",
            ),
            (
                "src/macos_vm_bridge/guest_candidate.py",
                "def candidate(): pass",
            ),
        ];
        let mut files = Vec::new();
        for (path, source) in sources {
            write_file(repo, path, source);
            files.push(PathBuf::from(path));
        }
        for area in ["workbench", "darwin_vm", "account_manager", "validation"] {
            for case in 0..25 {
                let path = format!("scripts/tests/{area}/test_case_{case}.py");
                write_file(repo, &path, "def test_case(): pass\n");
                files.push(PathBuf::from(path));
            }
        }
        files
    }

    fn assert_direct_base_snapshot_goal(goal: &str, fragment_count: usize) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let session = task_planning_session_with_test_inventory(
            repo,
            "",
            goal,
            goal_scope_test_inventory(repo),
        )?;
        let proposal = session.proposal();
        assert_eq!(proposal.fragments.len(), fragment_count);
        assert!(
            proposal.coverage_gaps.is_empty(),
            "{:?}",
            proposal.coverage_gaps
        );
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected one workstream, got {:?}", proposal.assignments);
        };
        assert_eq!(
            assignment.assigned_paths,
            [PathBuf::from(BASE_SNAPSHOT_PATH)]
        );
        assert_eq!(assignment.fragment_ids.len(), fragment_count);

        let plan = crate::supervise::supervisor_plan_from_task_planning_session_in_repo(
            repo, "", goal, &session,
        )?;
        // One direct Worker with no children is coordination Depth-1.
        let [worker] = plan.assignments.as_slice() else {
            panic!("expected one Worker");
        };
        assert_eq!(worker.role, crate::supervise::AgentRole::Worker);
        assert!(worker.worker_assignments.is_empty());
        assert_eq!(worker.assigned_paths, [PathBuf::from(BASE_SNAPSHOT_PATH)]);
        Ok(())
    }

    #[test]
    fn explicit_base_snapshot_paragraph_stays_at_depth_one() -> Result<()> {
        assert_direct_base_snapshot_goal(
            "Harden src/worktree/base_snapshot.rs so the license check, protected guard, and `session` validation stay consistent. Run `cargo test --lib worktree::base_snapshot`. Do not modify any other file.",
            1,
        )
    }

    #[test]
    fn explicit_base_snapshot_numbered_goal_stays_at_depth_one() -> Result<()> {
        assert_direct_base_snapshot_goal(
            "Harden `src/worktree/base_snapshot.rs`:\n\
             1. Keep license checks consistent.\n\
             2. Preserve the protected guard.\n\
             3. Return the original error when session setup fails.\n\
             4. Update workbench evaluation and validation messages inside the snapshot.\n\
             5. `cargo test --lib worktree::base_snapshot`.",
            6,
        )
    }

    #[test]
    fn explicit_base_snapshot_numbered_refinements_keep_the_lead_in_scope() -> Result<()> {
        assert_direct_base_snapshot_goal(
            "Harden src/worktree/base_snapshot.rs:\n\
             1. Reject git~1 path aliases.\n\
             2. Reject `NUL` in path names.\n\
             3. Run cargo test --lib worktree::base_snapshot.",
            4,
        )
    }

    #[test]
    fn explicit_goal_files_keep_distinct_workstreams() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let proposal = decompose_with_test_inventory(
            repo,
            "Harden snapshot validation and session setup",
            "1. Edit `src/worktree/base_snapshot.rs` to protect the `guard`.\n\
             2. Change `src/darwin_vm/session.rs` to report validation errors.",
            goal_scope_test_inventory(repo),
        )?;
        let scopes: Vec<_> = proposal
            .assignments
            .iter()
            .map(|assignment| assignment.assigned_paths.clone())
            .collect();
        assert_eq!(
            scopes,
            [
                vec![PathBuf::from(BASE_SNAPSHOT_PATH)],
                vec![PathBuf::from("src/darwin_vm/session.rs")],
            ]
        );
        assert!(proposal.disjointness.disjoint);
        assert!(proposal.coverage_gaps.is_empty());
        Ok(())
    }

    #[test]
    fn independent_fragments_keep_their_targets_in_either_order() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let mut files = goal_scope_test_inventory(repo);
        for (path, contents) in [
            ("README.md", "# Project"),
            ("src/alpha.rs", "pub fn alpha() {}"),
            ("src/a.rs", "pub fn example() {}"),
            ("src/optimizer/drift.rs", "pub fn detect() {}"),
        ] {
            write_file(repo, path, contents);
            files.push(PathBuf::from(path));
        }
        for (goal, first, second) in [
            (
                "1. Harden snapshot_tree.\n2. Update README.md.",
                BASE_SNAPSHOT_PATH,
                "README.md",
            ),
            (
                "1. Edit src/alpha.rs.\n2. Also update snapshot_tree.",
                "src/alpha.rs",
                BASE_SNAPSHOT_PATH,
            ),
            (
                "Edit src/alpha.rs:\n1. Also update snapshot_tree.",
                "src/alpha.rs",
                BASE_SNAPSHOT_PATH,
            ),
            (
                "1. Edit src/alpha.rs.\n2. Update the README.",
                "src/alpha.rs",
                "README.md",
            ),
            (
                "1. Edit src/a.rs.\n2. Update the README as well.",
                "src/a.rs",
                "README.md",
            ),
            (
                "1. Edit src/a.rs.\n2. Also harden detect against symlinks.",
                "src/a.rs",
                "src/first_run/detect.rs",
            ),
        ] {
            let proposal = decompose_with_test_inventory(repo, "", goal, files.clone())?;
            assert!(
                proposal.coverage_gaps.is_empty(),
                "{goal}: {:?}",
                proposal.coverage_gaps
            );
            let [left, right] = proposal.assignments.as_slice() else {
                panic!(
                    "{goal}: expected two workstreams, got {:?}",
                    proposal.assignments
                );
            };
            assert_eq!(left.fragment_ids, ["fragment-001"], "{goal}");
            assert_eq!(left.assigned_paths, [PathBuf::from(first)], "{goal}");
            assert_eq!(right.fragment_ids, ["fragment-002"], "{goal}");
            assert_eq!(right.assigned_paths, [PathBuf::from(second)], "{goal}");
        }
        assert_goal_paths(
            repo,
            "Also harden detect against symlinks.",
            &files,
            &["src/first_run/detect.rs"],
        )?;
        Ok(())
    }

    #[test]
    fn unresolved_pathless_list_item_does_not_inherit_the_previous_item() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "src/a.rs", "pub fn example() {}");
        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "1. Edit src/a.rs.\n2. Update the configuration parser.",
            vec![PathBuf::from("src/a.rs")],
        )?;
        assert_eq!(proposal.assignments.len(), 1);
        assert_eq!(proposal.assignments[0].fragment_ids, ["fragment-001"]);
        assert_eq!(proposal.coverage_gaps.len(), 1);
        assert_eq!(proposal.coverage_gaps[0].fragment_id, "fragment-002");
        Ok(())
    }

    #[test]
    fn reference_and_prohibition_clauses_do_not_claim_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let mut files = goal_scope_test_inventory(repo);
        for path in ["AGENTS.md", "docs/guide.md"] {
            write_file(repo, path, "# Guide");
            files.push(PathBuf::from(path));
        }
        for goal in [
            "Harden snapshot_tree and follow the style in AGENTS.md.",
            "Follow the style in AGENTS.md. Harden snapshot_tree.",
            "Harden snapshot_tree without changing AGENTS.md.",
            "Harden snapshot_tree. Do not modify AGENTS.md.",
            "Harden src/worktree/base_snapshot.rs. Do not touch scripts/.",
            "Harden src/worktree/base_snapshot.rs. Do not edit docs/. Leave tests/ untouched.",
            "Harden src/worktree/base_snapshot.rs. Do not modify any files under src/darwin_vm/.",
        ] {
            let proposal = decompose_with_test_inventory(repo, "", goal, files.clone())?;
            assert!(
                proposal.coverage_gaps.is_empty(),
                "{goal}: {:?}",
                proposal.coverage_gaps
            );
            let [assignment] = proposal.assignments.as_slice() else {
                panic!("{goal}: expected one workstream");
            };
            assert_eq!(
                assignment.assigned_paths,
                [PathBuf::from(BASE_SNAPSHOT_PATH)],
                "{goal}"
            );
        }
        Ok(())
    }

    #[test]
    fn unresolved_targets_leave_fragment_coverage_gaps() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "src/a.rs", "pub fn example() {}");
        let files = vec![PathBuf::from("src/a.rs")];
        for (instruction, missing) in [
            ("Edit src/missing.rs.", "src/missing.rs"),
            ("Create tests/new_test.rs.", "tests/new_test.rs"),
            ("Edit src/a.rs and src/missing.rs:42.", "src/missing.rs"),
            ("Edit src/missing.", "src/missing"),
            ("Edit ./missing.", "missing"),
            ("Edit the file unknown/file.custom.", "unknown/file.custom"),
        ] {
            let goal = format!("1. Edit src/a.rs.\n2. {instruction}");
            let proposal = decompose_with_test_inventory(repo, "", &goal, files.clone())?;
            let [assignment] = proposal.assignments.as_slice() else {
                panic!("{goal}: expected one workstream");
            };
            assert_eq!(assignment.assigned_paths, files);
            assert_eq!(assignment.fragment_ids, ["fragment-001"]);
            let [gap] = proposal.coverage_gaps.as_slice() else {
                panic!("{goal}: expected one gap");
            };
            assert_eq!(gap.fragment_id, "fragment-002");
            assert_eq!(gap.kind, TaskCoverageGapKind::UnmatchedScope);
            assert!(gap.message.contains(missing), "{gap:?}");
        }
        Ok(())
    }

    #[test]
    fn common_path_spellings_resolve_to_inventory_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = ["src/a.rs", "README.md", "Makefile"];
        for path in paths {
            write_file(repo, path, "");
        }
        let files = paths.map(PathBuf::from).to_vec();
        for (mention, expected) in [
            ("src/a.rs:42", "src/a.rs"),
            ("src/a.rs:42:10", "src/a.rs"),
            ("src/a.rs#L10", "src/a.rs"),
            ("src/a.rs#L10-L20", "src/a.rs"),
            ("**src/a.rs**", "src/a.rs"),
            ("[src/a.rs](url)", "src/a.rs"),
            ("[src/a.rs](file:///repo/src/a.rs)", "src/a.rs"),
            ("(src/a.rs)", "src/a.rs"),
            ("SRC/A.RS", "src/a.rs"),
            ("readme.md", "README.md"),
            ("makefile", "Makefile"),
            ("src/a.rs's validation", "src/a.rs"),
            ("src/a.rs’s validation", "src/a.rs"),
        ] {
            let goal = format!("Update {mention}.");
            let proposal = decompose_with_test_inventory(repo, "", &goal, files.clone())?;
            assert!(
                proposal.coverage_gaps.is_empty(),
                "{goal}: {:?}",
                proposal.coverage_gaps
            );
            let [assignment] = proposal.assignments.as_slice() else {
                panic!("{goal}: expected one workstream");
            };
            assert_eq!(
                assignment.assigned_paths,
                [PathBuf::from(expected)],
                "{goal}"
            );
        }
        Ok(())
    }

    #[test]
    fn named_root_files_win_over_nested_basenames() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = [
            "README.md",
            "account-manager/README.md",
            "Cargo.toml",
            "account-manager/src-tauri/Cargo.toml",
        ];
        for path in files {
            write_file(repo, path, "");
        }
        for (name, path) in [
            ("README.md", "README.md"),
            ("readme.md", "README.md"),
            ("Cargo.toml", "Cargo.toml"),
            ("CARGO.TOML", "Cargo.toml"),
        ] {
            assert_goal_paths(
                repo,
                &format!("Update {name}."),
                &files.map(PathBuf::from),
                &[path],
            )?;
        }
        Ok(())
    }

    #[test]
    fn named_paths_survive_punctuation_prose_and_japanese_text() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "src/a.rs", "pub fn example() {}");
        write_file(repo, "src/処理.rs", "pub fn process() {}");
        write_file(repo, "src/nlp/処理.rs", "pub fn process() {}");
        write_file(repo, "src/nlp/other.rs", "pub fn other() {}");
        let files = [
            "src/a.rs",
            "src/処理.rs",
            "src/nlp/処理.rs",
            "src/nlp/other.rs",
        ]
        .map(PathBuf::from);
        for goal in [
            "Harden src/a.rs for read/write errors.",
            "Harden src/a.rs for and/or, CI/CD, input/output, true/false, yes/no, pass/fail, before/after, host/guest, and parent/child cases.",
            "Replace `.unwrap()` calls in src/a.rs.",
            "Validate config.timeout in src/a.rs.",
            "Validate Node.js, Next.js, Vue.js, Nuxt.js, React.js, Express.js, Three.js, D3.js, Deno.js, and Bun.js settings in src/a.rs.",
            "Can you harden src/a.rs?",
            "Fix src/a.rs:42-50.",
            "Fix src/a.rs:42:10-50.",
            "Fix src/a.rs#L10-L20!",
            "Fix src/a.rs; add a guard.",
            "Fix src/a.rs, then add a guard.",
            "Fix src/a.rs:",
            "src/a.rsを修正してください。",
            "対象はsrc/a.rsです。",
            "src/a.rsのI/O処理を修正",
            "src/a.rsで有効/無効を修正",
            "src/a.rsの入力/出力を修正",
            "src/a.rsのCI/CD設定を更新",
            "src/a.rsにI/O処理を追加",
            "src/a.rsに入力/出力を追加",
            "src/a.rsにCI/CD設定を作成",
            "`src/a.rs`にI/O処理を追加",
            "`src/a.rs`に入力/出力を追加",
            "「src/a.rs」にI/O処理を追加",
            "src/a.rs に I/O処理を追加",
            "src/a.rsに、CI/CD設定を作成",
            "src/a.rsへI/O処理を追加",
            "src/a.rsの入力/出力を作成",
        ] {
            assert_goal_paths(repo, goal, &files, &["src/a.rs"])?;
        }
        assert_goal_paths(repo, "Update src/処理.rs.", &files, &["src/処理.rs"])?;
        assert_goal_paths(repo, "src/処理.rsを修正", &files, &["src/処理.rs"])?;
        for goal in ["対象はsrc/nlp/処理.rsです", "src/nlp/処理.rs。"] {
            assert_goal_paths(repo, goal, &files, &["src/nlp/処理.rs"])?;
        }
        write_file(repo, "src/Node.js", "");
        assert_goal_paths(
            repo,
            "Update Node.js.",
            &[PathBuf::from("src/Node.js")],
            &["src/Node.js"],
        )?;
        Ok(())
    }

    #[test]
    fn japanese_path_lists_resolve_every_named_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = ["src/a.rs", "src/b.rs"];
        for path in paths {
            write_file(repo, path, "");
        }
        let files = paths.map(PathBuf::from);
        for goal in [
            "src/a.rs、src/b.rsを修正してください。",
            "src/a.rsとsrc/b.rsを修正",
            "対象はsrc/a.rs、src/b.rsです",
            "対象は「src/a.rs」と【src/b.rs】です。",
        ] {
            assert_goal_paths(repo, goal, &files, &paths)?;
        }
        Ok(())
    }

    #[test]
    fn japanese_missing_paths_fail_closed() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = [
            "src/a.rs",
            "src/nlp/処理.rs",
            "src/nlp/other.rs",
            "docs/日本語/other.md",
            "README.md",
            "処理.rs",
        ];
        for path in paths {
            write_file(repo, path, "");
        }
        let files = paths.map(PathBuf::from);
        let inventory = files.iter().cloned().collect();
        for (goal, missing, names_existing_file) in [
            ("対象はsrc/a.rs、src/missing.rsです", "src/missing.rs", true),
            ("src/a.rsとsrc/missing.rsを修正", "src/missing.rs", true),
            ("src/missing.rsとsrc/a.rsを修正", "src/missing.rs", true),
            ("src/nlp/新規.rsを作成して", "src/nlp/新規.rs", false),
            ("Add src/nlp/新規.rs", "src/nlp/新規.rs", false),
            ("src/nlp/処理２.rsを修正", "src/nlp/処理２.rs", false),
            ("Add src/新規/処理.rs", "src/新規/処理.rs", false),
            ("src/新規/処理.rsを修正", "src/新規/処理.rs", false),
            ("src/a.rsとsrc/新規/b.rsを修正", "src/新規/b.rs", true),
            ("src/a.rsと新規/b.rsを修正", "新規/b.rs", true),
            ("src/a.rsに新規/b.rsを追加", "新規/b.rs", true),
            ("src/a.rsにscripts/手順を追加", "scripts/手順", true),
            ("docs/日本語/guide.md", "docs/日本語/guide.md", false),
            (
                "src/nlp/ユーザー・設定.rs",
                "src/nlp/ユーザー・設定.rs",
                false,
            ),
            (
                "Add src/新規-2/処理_設定.rs.",
                "src/新規-2/処理_設定.rs",
                false,
            ),
            ("docs/日本語README.md", "docs/日本語README.md", false),
            ("docs/日本語のREADME.md", "docs/日本語のREADME.md", false),
            ("src/nlp/新規処理.rs", "src/nlp/新規処理.rs", false),
            ("src/nlp/の処理.rs", "src/nlp/の処理.rs", false),
            ("Add src/nlp/はじめに", "src/nlp/はじめに", false),
            ("Add src/nlp/もくじ", "src/nlp/もくじ", false),
            ("Add src/nlp/やること", "src/nlp/やること", false),
            ("Add 新規/手順", "新規/手順", false),
            ("Create 新規/手順", "新規/手順", false),
            ("新規/手順を作成", "新規/手順", false),
            ("新規/手順を追加", "新規/手順", false),
            ("src/nlp/処理.test.rsを修正", "src/nlp/処理.test.rs", false),
            (
                "Add src/nlp/file.新規.rs’s guard",
                "src/nlp/file.新規.rs",
                false,
            ),
        ] {
            let named = match_named_paths_in_text(goal, &inventory);
            assert_eq!(named.unresolved, [missing], "{goal}");
            let expected = names_existing_file.then(|| PathBuf::from("src/a.rs"));
            assert_eq!(named.resolved, expected.into_iter().collect(), "{goal}");
            let error = decompose_with_test_inventory(repo, "", goal, files.to_vec())
                .expect_err("an unresolved named path must prevent assignment");
            assert!(
                error.to_string().contains(&format!("'{missing}'")),
                "{goal}: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn japanese_directory_targets_resolve_at_the_full_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = [
            "docs/日本語/guide.md",
            "docs/other.md",
            "src/a.rs",
            "src/generated/b.rs",
            "src/nlp/other.rs",
            "src/nlp/はじめに/guide.md",
        ];
        for path in paths {
            write_file(repo, path, "");
        }
        let files = paths.map(PathBuf::from);
        for (goal, expected) in [
            ("docs/日本語を修正", &["docs/日本語/guide.md"][..]),
            (
                "src/nlp/はじめに/を修正",
                &["src/nlp/はじめに/guide.md"][..],
            ),
            (
                "src/a.rsとsrc/generated/を修正",
                &["src/a.rs", "src/generated/b.rs"][..],
            ),
        ] {
            assert_goal_paths(repo, goal, &files, expected)?;
        }
        Ok(())
    }

    #[test]
    fn unicode_named_paths_preserve_stems_and_directory_targets() {
        for (goal, target, inventory_entry, names_existing_file) in [
            ("Add 新規.rs", "新規.rs", "新規.rs", false),
            ("新規.rsを作成", "新規.rs", "新規.rs", false),
            ("新規/処理.rs", "新規/処理.rs", "新規/処理.rs", false),
            (
                "日本語/guide.md",
                "日本語/guide.md",
                "日本語/guide.md",
                false,
            ),
            ("src/a.rsと新規.rsを修正", "新規.rs", "新規.rs", true),
            ("src/a.rsと新規/b.rsを修正", "新規/b.rs", "新規/b.rs", true),
            (
                "Update docs/日本語",
                "docs/日本語",
                "docs/日本語/guide.md",
                false,
            ),
            ("Add src/nlp/新規", "src/nlp/新規", "src/nlp/新規", false),
            (
                "src/a.rsとsrc/generated/を修正",
                "src/generated/",
                "src/generated/b.rs",
                true,
            ),
        ] {
            let mut inventory = BTreeSet::from([PathBuf::from("src/a.rs")]);
            let mut expected = if names_existing_file {
                inventory.clone()
            } else {
                BTreeSet::new()
            };

            let missing = match_named_paths_in_text(goal, &inventory);
            assert_eq!(missing.resolved, expected, "{goal}");
            assert_eq!(missing.unresolved, [target], "{goal}");

            inventory.insert(PathBuf::from(inventory_entry));
            expected.insert(PathBuf::from(inventory_entry));
            let existing = match_named_paths_in_text(goal, &inventory);
            assert_eq!(existing.resolved, expected, "{goal}");
            assert!(
                existing.unresolved.is_empty(),
                "{goal}: {:?}",
                existing.unresolved
            );
        }
    }

    #[test]
    fn possessives_preserve_later_paths_and_closed_code_spans() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        for path in ["src/a.rs", "src/b.rs"] {
            write_file(repo, path, "pub fn example() {}");
        }
        let files = ["src/a.rs", "src/b.rs"].map(PathBuf::from);
        for (goal, expected) in [
            (
                "Harden `src/a.rs`'s guard and `src/b.rs`.",
                &["src/a.rs", "src/b.rs"][..],
            ),
            (
                "Fix `snapshot_tree`'s handling in src/a.rs.",
                &["src/a.rs"][..],
            ),
            (
                "Harden **src/a.rs**'s guard and src/b.rs.",
                &["src/a.rs", "src/b.rs"][..],
            ),
            (
                "Harden **src/a.rs**’s guard and 'src/b.rs'.",
                &["src/a.rs", "src/b.rs"][..],
            ),
        ] {
            assert_goal_paths(repo, goal, &files, expected)?;
        }
        Ok(())
    }

    #[test]
    fn constraints_remove_direct_objects_and_keep_affirmative_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = ["src/a.rs", "src/b.rs", "scripts/check.sh", "docs/guide.md"];
        for path in files {
            write_file(repo, path, "");
        }
        for goal in [
            "Never panic on malformed input in src/a.rs.",
            "Without changing the public API, harden src/a.rs.",
            "Fix the bug where we don't validate input in src/a.rs.",
            "Keep the public API unchanged while hardening src/a.rs.",
            "**Do not** modify src/b.rs. Harden src/a.rs.",
            "Harden `src/a.rs`'s guard. Do not modify src/b.rs.",
            "Harden `src/a.rs`を修正. Do not modify src/b.rs.",
            "Update `foo`-based logic in src/a.rs. Do not modify src/b.rs.",
            r"Reject `\` in src/a.rs. Do not modify src/b.rs.",
            "Update src/a.rs. Do not modify the existing src/b.rs.",
            "Do not touch scripts/. Harden src/a.rs.",
            "Don't touch src/b.rs or scripts/, and harden src/a.rs.",
            "Leave src/b.rs unchanged and harden src/a.rs.",
            "Harden src/a.rs (see docs/guide.md).",
            "Refer to [the guide](docs/guide.md) and harden src/a.rs.",
        ] {
            assert_goal_paths(repo, goal, &files.map(PathBuf::from), &["src/a.rs"])?;
        }
        Ok(())
    }

    #[test]
    fn relative_markdown_destinations_and_explicit_license_spellings_are_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = [
            "LICENSE",
            "account-manager/LICENSE",
            "docs/guide.md",
            "src/a.rs",
        ];
        for path in files {
            write_file(repo, path, "");
        }
        for (goal, path) in [
            ("Update [the guide](docs/guide.md).", "docs/guide.md"),
            ("License checks need hardening in src/a.rs.", "src/a.rs"),
            ("Update LICENSE.", "LICENSE"),
            ("Update `License`.", "LICENSE"),
            ("Update ./LICENSE.", "LICENSE"),
        ] {
            assert_goal_paths(repo, goal, &files.map(PathBuf::from), &[path])?;
        }
        Ok(())
    }

    fn assert_goal_paths(
        repo: &Path,
        goal: &str,
        files: &[PathBuf],
        expected: &[&str],
    ) -> Result<()> {
        let proposal = decompose_with_test_inventory(repo, "", goal, files.to_vec())
            .with_context(|| format!("could not plan {goal:?}"))?;
        assert!(
            proposal.coverage_gaps.is_empty(),
            "{goal}: {:?}",
            proposal.coverage_gaps
        );
        let [assignment] = proposal.assignments.as_slice() else {
            panic!(
                "{goal}: expected one workstream, got {:?}",
                proposal.assignments
            );
        };
        let expected = expected.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(assignment.assigned_paths, expected, "{goal}");
        Ok(())
    }

    #[test]
    fn ambiguous_bare_filenames_are_coverage_gaps() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = ["src/alpha/mod.rs", "src/beta/mod.rs"];
        for path in paths {
            write_file(repo, path, "");
        }
        for name in ["mod.rs", "MOD.RS"] {
            let proposal = decompose_with_test_inventory(
                repo,
                "",
                &format!("Update {name}."),
                paths.map(PathBuf::from).to_vec(),
            )?;
            assert!(proposal.assignments.is_empty());
            assert_eq!(proposal.coverage_gaps.len(), 1);
            assert!(proposal.coverage_gaps[0].message.contains(name));
            assert!(proposal
                .diagnostics
                .notes
                .iter()
                .any(|note| note.contains("ambiguous")));
        }
        Ok(())
    }

    #[test]
    fn broad_prose_directory_expansion_requires_a_scope_declaration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = (0..=MAX_NAMED_PATH_EXPANSION)
            .map(|index| PathBuf::from(format!("src/generated/file_{index}.txt")))
            .collect::<Vec<_>>();
        for path in &files {
            write_file(repo, &path.to_string_lossy(), "");
        }

        for (goal, diagnostic) in [
            ("Edit src/.", "overbroad"),
            ("Edit src/generated/.", "128-file expansion limit"),
        ] {
            let proposal = decompose_with_test_inventory(repo, "", goal, files.clone())?;
            assert!(proposal.assignments.is_empty(), "{goal}");
            assert_eq!(proposal.coverage_gaps.len(), 1, "{goal}");
            assert!(
                proposal
                    .diagnostics
                    .notes
                    .iter()
                    .any(|note| note.contains(diagnostic)),
                "{goal}: {:?}",
                proposal.diagnostics.notes
            );
        }

        let proposal = decompose_with_test_inventory(repo, "", "Scope: src/ only.", files.clone())?;
        assert!(proposal.coverage_gaps.is_empty());
        assert_eq!(proposal.assignments.len(), 1);
        assert_eq!(proposal.assignments[0].assigned_paths.len(), files.len());
        Ok(())
    }

    #[test]
    fn prose_goal_still_matches_rust_symbols() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "Harden snapshot_tree.",
            goal_scope_test_inventory(repo),
        )?;
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected one workstream");
        };
        assert_eq!(
            assignment.assigned_paths,
            [PathBuf::from(BASE_SNAPSHOT_PATH)]
        );
        assert_eq!(
            assignment.semantic_symbols,
            ["crate::worktree::base_snapshot::snapshot_tree"]
        );
        Ok(())
    }

    #[test]
    fn explicit_goal_keeps_test_edits_and_excludes_validation_command_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "Harden src/worktree/base_snapshot.rs and add tests in tests/worktree_guard_cli.rs. Run `rustc account-manager/core/build.rs`.",
            goal_scope_test_inventory(repo),
        )?;
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected the source and test files together");
        };
        assert_eq!(
            assignment.assigned_paths,
            [
                PathBuf::from(BASE_SNAPSHOT_PATH),
                PathBuf::from("tests/worktree_guard_cli.rs"),
            ]
        );
        Ok(())
    }

    #[test]
    fn run_clauses_require_a_command_before_excluding_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let paths = [
            "src/a.rs",
            "scripts/Cargo.toml",
            "scripts/check.py",
            "tools/check.bash",
            "tools/check.ps1",
            "tools/check.py",
            "tools/check.sh",
        ];
        for path in paths {
            write_file(repo, path, "");
        }
        let files = paths.map(PathBuf::from);
        for goal in [
            "Harden the load and run paths in src/a.rs.",
            "Fix the compile and run steps in src/a.rs.",
            "Harden src/a.rs and run cargo test --lib --manifest-path scripts/Cargo.toml.",
            "Harden src/a.rs and run python3 scripts/check.py.",
            "Harden src/a.rs, then run the checks with ./scripts/check.py.",
            "Harden src/a.rs then run unit tests via tools/check.py.",
            "Harden `src/a.rs`'s guard. Run \"python3 scripts/check.py\".",
            "Harden src/a.rs. Run tools/check.py.",
            "Harden src/a.rs. Run tools/check.sh.",
            "Harden src/a.rs. Run tools/check.bash.",
            "Harden src/a.rs. Run tools/check.ps1.",
            "Harden src/a.rs. Run shellcheck tools/check.sh.",
        ] {
            assert_goal_paths(repo, goal, &files, &["src/a.rs"])?;
        }
        Ok(())
    }

    #[test]
    fn explicit_extensionless_root_file_does_not_match_nested_basenames() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "Don't change the test guard. Update LICENSE and src/worktree/base_snapshot.rs.",
            goal_scope_test_inventory(repo),
        )?;
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected the two named files together");
        };
        assert_eq!(
            assignment.assigned_paths,
            [PathBuf::from("LICENSE"), PathBuf::from(BASE_SNAPSHOT_PATH)]
        );
        Ok(())
    }

    #[test]
    fn explicit_directory_goals_expand_only_within_each_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        let files = goal_scope_test_inventory(repo);
        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "Scope: src/ only.\n1. Keep workbench evaluation and license validation consistent.",
            files.clone(),
        )?;
        let [assignment] = proposal.assignments.as_slice() else {
            panic!("expected one directory workstream");
        };
        let mut expected: Vec<_> = files
            .iter()
            .filter(|path| path.starts_with("src"))
            .cloned()
            .collect();
        expected.sort();
        assert_eq!(assignment.assigned_paths, expected);
        assert!(proposal.coverage_gaps.is_empty());

        let proposal = decompose_with_test_inventory(
            repo,
            "",
            "1. Edit src/worktree/ to harden session validation.\n2. Edit src/darwin_vm/ to harden snapshot validation.",
            files,
        )?;
        let [snapshot, session] = proposal.assignments.as_slice() else {
            panic!("expected two directory workstreams");
        };
        assert_eq!(snapshot.assigned_paths, [PathBuf::from(BASE_SNAPSHOT_PATH)]);
        assert_eq!(
            session.assigned_paths,
            [PathBuf::from("src/darwin_vm/session.rs")]
        );
        Ok(())
    }

    fn write_file(repo: &Path, relative: &str, contents: &str) {
        let path = repo.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(path, contents).expect("write file");
    }

    fn commit_all_test_files(repo: &git2::Repository, message: &str) -> git2::Oid {
        let mut index = repo.index().expect("open index");
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .expect("add test files");
        index.write().expect("write index");
        let tree_id = index.write_tree().expect("write tree");
        let tree = repo.find_tree(tree_id).expect("find tree");
        let signature =
            git2::Signature::now("mars test", "mars-test@example.invalid").expect("signature");
        repo.commit(Some("HEAD"), &signature, &signature, message, &tree, &[])
            .expect("commit test files")
    }

    #[test]
    fn semantic_unsupported_files_outside_the_task_keep_the_proposal_clean() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_entry() {}\n");
        write_file(repo, "src/beta.rs", "pub fn beta_entry() {}\n");
        write_file(repo, "web/app.ts", "export const value = 1;\n");
        write_file(repo, "web/view.tsx", "export const value = 1;\n");
        write_file(repo, "tools/build.mjs", "export const value = 1;\n");
        let files = vec![
            PathBuf::from("src/alpha.rs"),
            PathBuf::from("src/beta.rs"),
            PathBuf::from("web/app.ts"),
            PathBuf::from("web/view.tsx"),
            PathBuf::from("tools/build.mjs"),
        ];
        let body = "- Update `src/alpha.rs` so that alpha_entry returns unit.\n- Update `src/beta.rs` so that beta_entry returns unit.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert!(!proposal.diagnostics.degraded);
        assert!(proposal
            .diagnostics
            .notes
            .iter()
            .all(|note| !note.contains("semantic scan reported")));
        assert!(proposal
            .diagnostics
            .notes
            .iter()
            .all(|note| !note.contains("no language adapter")));
        let assigned: Vec<Vec<PathBuf>> = proposal
            .assignments
            .iter()
            .map(|assignment| assignment.assigned_paths.clone())
            .collect();
        assert_eq!(
            assigned,
            vec![
                vec![PathBuf::from("src/alpha.rs")],
                vec![PathBuf::from("src/beta.rs")]
            ]
        );

        let rust_only = vec![PathBuf::from("src/alpha.rs"), PathBuf::from("src/beta.rs")];
        let baseline = decompose_with_test_inventory(repo, "", body, rust_only)
            .expect("plan rust-only decomposition");
        assert_eq!(proposal.assignments, baseline.assignments);
        assert_eq!(proposal.coverage_gaps, baseline.coverage_gaps);
        assert_eq!(proposal.diagnostics, baseline.diagnostics);
    }

    #[test]
    fn semantic_unsupported_file_named_by_the_task_degrades_the_proposal() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_entry() {}\n");
        write_file(repo, "src/beta.rs", "pub fn beta_entry() {}\n");
        write_file(repo, "web/app.rb", "VALUE = 1\n");
        write_file(repo, "web/view.erb", "<%= VALUE %>\n");
        write_file(repo, "tools/build.lua", "local value = 1\n");
        let files = vec![
            PathBuf::from("src/alpha.rs"),
            PathBuf::from("src/beta.rs"),
            PathBuf::from("web/app.rb"),
            PathBuf::from("web/view.erb"),
            PathBuf::from("tools/build.lua"),
        ];
        let body = "- Update `web/app.rb` so that it defines a second constant.\n- Update `src/alpha.rs` so that alpha_entry returns unit.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert!(proposal.diagnostics.degraded);
        assert_eq!(
            proposal
                .diagnostics
                .notes
                .iter()
                .filter(|note| note.as_str()
                    == "semantic scan has no language adapter for 1 proposed path(s); affected fragments use path-only scope")
                .count(),
            1
        );
        assert!(proposal
            .diagnostics
            .notes
            .iter()
            .all(|note| !note.contains("semantic scan reported")));
        assert!(proposal.assignments.iter().any(|assignment| assignment
            .assigned_paths
            .contains(&PathBuf::from("web/app.rb"))));
    }

    #[test]
    fn semantic_unsupported_files_do_not_mask_rust_parse_errors() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/alpha.rs", "pub fn alpha_entry() {}\n");
        write_file(repo, "src/broken.rs", "pub fn broken(");
        write_file(repo, "web/app.ts", "export const value = 1;\n");
        let files = vec![
            PathBuf::from("src/alpha.rs"),
            PathBuf::from("src/broken.rs"),
            PathBuf::from("web/app.ts"),
        ];
        let body = "- Update `src/alpha.rs` so that alpha_entry returns unit.\n- Update `src/broken.rs` so that it parses again.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert!(proposal.diagnostics.degraded);
        assert!(proposal.diagnostics.notes.iter().any(|note| note
            == "semantic scan reported 1 source error(s); affected fragments may have incomplete semantic intents"));
        assert!(proposal
            .diagnostics
            .notes
            .iter()
            .all(|note| !note.contains("no language adapter")));
    }

    #[test]
    fn named_path_scope_ignores_prose_symbol_matches_outside_named_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/notes/alpha.rs", "pub fn rewrap_alpha() {}\n");
        write_file(repo, "src/notes/beta.rs", "pub fn rewrap_beta() {}\n");
        write_file(
            repo,
            "src/helpers.rs",
            "pub fn comment() {}\npub fn line() {}\npub struct Marker;\nimpl Marker {\n    pub fn keep(&self) {}\n}\n",
        );
        let files = vec![
            PathBuf::from("src/notes/alpha.rs"),
            PathBuf::from("src/notes/beta.rs"),
            PathBuf::from("src/helpers.rs"),
        ];
        let body = "- In `src/notes/alpha.rs`, rewrap the comment line and keep the text.\n- In `src/notes/beta.rs`, rewrap the comment line and keep the text.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert_eq!(proposal.assignments.len(), 2);
        let assigned: Vec<Vec<PathBuf>> = proposal
            .assignments
            .iter()
            .map(|assignment| assignment.assigned_paths.clone())
            .collect();
        assert_eq!(
            assigned,
            vec![
                vec![PathBuf::from("src/notes/alpha.rs")],
                vec![PathBuf::from("src/notes/beta.rs")]
            ]
        );
        assert!(proposal.assignments.iter().all(|assignment| !assignment
            .assigned_paths
            .contains(&PathBuf::from("src/helpers.rs"))));
        assert!(proposal.assignments.iter().all(|assignment| {
            assignment
                .semantic_symbols
                .iter()
                .all(|symbol| !symbol.starts_with("crate::helpers"))
                && assignment
                    .semantic_modules
                    .iter()
                    .all(|module| !module.starts_with("crate::helpers"))
        }));
    }

    #[test]
    fn named_path_scope_excludes_code_span_symbols_outside_named_paths() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/notes/alpha.rs", "pub fn rewrap_alpha() {}\n");
        write_file(repo, "src/notes/beta.rs", "pub fn rewrap_beta() {}\n");
        write_file(
            repo,
            "src/helpers.rs",
            "pub fn comment() {}\npub fn line() {}\npub struct Marker;\nimpl Marker {\n    pub fn keep(&self) {}\n}\n",
        );
        let files = vec![
            PathBuf::from("src/notes/alpha.rs"),
            PathBuf::from("src/notes/beta.rs"),
            PathBuf::from("src/helpers.rs"),
        ];
        let body = "- In `src/notes/alpha.rs`, call `comment` from the helpers in `rewrap_alpha`.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert_eq!(proposal.assignments.len(), 1);
        let assignment = &proposal.assignments[0];
        assert_eq!(
            assignment.assigned_paths,
            vec![PathBuf::from("src/notes/alpha.rs")]
        );
        assert_eq!(
            assignment.semantic_symbols,
            ["crate::notes::alpha::rewrap_alpha"]
        );
    }

    #[test]
    fn named_path_scope_leaves_fragments_without_named_paths_unchanged() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        write_file(repo, "src/notes/alpha.rs", "pub fn rewrap_alpha() {}\n");
        write_file(repo, "src/notes/beta.rs", "pub fn rewrap_beta() {}\n");
        write_file(
            repo,
            "src/helpers.rs",
            "pub fn comment() {}\npub fn line() {}\npub struct Marker;\nimpl Marker {\n    pub fn keep(&self) {}\n}\n",
        );
        let files = vec![
            PathBuf::from("src/notes/alpha.rs"),
            PathBuf::from("src/notes/beta.rs"),
            PathBuf::from("src/helpers.rs"),
        ];
        let body = "- Rewrap the comment line in the helpers.";
        let proposal =
            decompose_with_test_inventory(repo, "", body, files).expect("plan decomposition");
        assert!(proposal.assignments.iter().any(|assignment| assignment
            .assigned_paths
            .contains(&PathBuf::from("src/helpers.rs"))));
    }

    #[test]
    fn greenfield_self_explore_lowers_new_files_only_leaves_and_rejects_unsafe_or_overlapping_targets(
    ) {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init empty repo");
        fs::create_dir_all(repo.join("src")).expect("create src");
        fs::create_dir_all(repo.join("tests")).expect("create tests");
        fs::create_dir_all(repo.join(".agents")).expect("create .agents");
        fs::create_dir_all(repo.join(".github/workflows")).expect("create .github/workflows");
        fs::create_dir_all(repo.join(".claude")).expect("create .claude");

        let config = ProviderPlanningConfig::new("greenfield", "planner-model")
            .with_max_child_assignments(8)
            .with_max_depth(2)
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);
        let spec =
            "- Build core calculator in src/calc.py.\n- Add unit tests in tests/test_calc.py.";

        // Valid greenfield plan on an empty repo: zero pre-existing assigned_paths,
        // both explicit empty assigned_paths and omitted assigned_paths work cleanly.
        let valid_reply = serde_json::json!({
            "assignments": [{
                "id": "root-greenfield",
                "task": "Coordinate greenfield calculator and tests.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/calc.py", "tests/test_calc.py"],
                "child_assignments": [
                    {
                        "id": "leaf-calc",
                        "task": "Implement src/calc.py.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/calc.py"]
                    },
                    {
                        "id": "leaf-tests",
                        "task": "Add tests/test_calc.py.",
                        "fragment_ids": ["fragment-002"],
                        "new_files": ["tests/test_calc.py"]
                    }
                ]
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("greenfield-proposal", &valid_reply)
            .expect("script valid greenfield reply");
        let session = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect("greenfield new_files-only plan should succeed");
        assert_eq!(session.proposal().assignments.len(), 2);
        assert_eq!(
            session.proposal().assignments[0].assigned_paths,
            vec![PathBuf::from("src/calc.py")]
        );
        assert_eq!(
            session.proposal().assignments[1].assigned_paths,
            vec![PathBuf::from("tests/test_calc.py")]
        );
        assert_eq!(session.provider_assignment_tree().len(), 1);
        assert_eq!(
            session.provider_assignment_tree()[0].child_assignments[0].new_files,
            vec![PathBuf::from("src/calc.py")]
        );
        assert_eq!(
            session.provider_assignment_tree()[0].child_assignments[1].new_files,
            vec![PathBuf::from("tests/test_calc.py")]
        );

        // Zero-file assignment (neither assigned_paths nor new_files) must fail closed.
        let zero_file_reply = serde_json::json!({
            "assignments": [{
                "id": "empty-leaf",
                "task": "Do nothing.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": []
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("greenfield-proposal", &zero_file_reply)
            .expect("script zero-file reply");
        assert!(with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .is_err());

        // Traversal, hidden dot-prefixed components (.env, .github/workflows/ci.yml,
        // .claude/settings.json, .git/.mars/.agents), and empty paths must fail closed.
        for bad_target in [
            "../escape.py",
            "src/../escape.py",
            ".env",
            "src/.env",
            ".github/workflows/ci.yml",
            ".claude/settings.json",
            ".git/hooks/pre-commit",
            ".mars/state.json",
            ".agents/secret.md",
            "",
        ] {
            let bad_reply = serde_json::json!({
                "assignments": [{
                    "id": "bad-leaf",
                    "task": "Write unsafe target.",
                    "fragment_ids": ["fragment-001", "fragment-002"],
                    "assigned_paths": [],
                    "new_files": [bad_target]
                }]
            });
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("greenfield-proposal", &bad_reply)
                .expect("script bad target");
            assert!(
                with_index_inventory_for_test(|| {
                    propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
                })
                .is_err(),
                "unexpectedly accepted unsafe greenfield new_file '{bad_target}'"
            );
        }

        // Overlapping sibling new_files (exact and case-folded) must fail closed.
        for (left_file, right_file) in [
            ("src/shared.py", "src/shared.py"),
            ("src/shared.py", "src/SHARED.py"),
        ] {
            let overlap_reply = serde_json::json!({
                "assignments": [
                    {
                        "id": "left",
                        "task": "Create left file.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": [left_file]
                    },
                    {
                        "id": "right",
                        "task": "Create overlapping right file.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": [right_file]
                    }
                ]
            });
            let mut provider = FakeProvider::new("fake-planner", "planner-model");
            provider
                .push_json_response("greenfield-proposal", &overlap_reply)
                .expect("script overlapping siblings");
            assert!(
                with_index_inventory_for_test(|| {
                    propose_task_decomposition_with_provider(
                        repo,
                        "",
                        spec,
                        &mut provider,
                        &config,
                    )
                })
                .is_err(),
                "unexpectedly accepted overlapping sibling new_files '{left_file}' and '{right_file}'"
            );
        }

        // Child path outside parent's declared paths must fail closed.
        let child_outside_parent = serde_json::json!({
            "assignments": [{
                "id": "root-greenfield",
                "task": "Coordinate calculator and tests.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/calc.py"],
                "child_assignments": [
                    {
                        "id": "leaf-calc",
                        "task": "Implement src/calc.py.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/calc.py"]
                    },
                    {
                        "id": "leaf-tests",
                        "task": "Add tests/test_calc.py.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": ["tests/test_calc.py"]
                    }
                ]
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("greenfield-proposal", &child_outside_parent)
            .expect("script child outside parent");
        let error = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect_err("child path outside parent scope must fail closed");
        assert!(
            format!("{error:#}").contains("outside parent 'root-greenfield' scope"),
            "{error:#}"
        );

        // Orphaned parent new_file not owned by any descendant leaf must fail closed.
        let orphan_parent_new_file = serde_json::json!({
            "assignments": [{
                "id": "root-greenfield",
                "task": "Coordinate calculator and tests.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/calc.py", "tests/test_calc.py", "src/orphan.py"],
                "child_assignments": [
                    {
                        "id": "leaf-calc",
                        "task": "Implement src/calc.py.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/calc.py"]
                    },
                    {
                        "id": "leaf-tests",
                        "task": "Add tests/test_calc.py.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": ["tests/test_calc.py"]
                    }
                ]
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("greenfield-proposal", &orphan_parent_new_file)
            .expect("script orphaned parent new_file");
        let error = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect_err("orphaned parent new_file must fail closed");
        assert!(
            format!("{error:#}").contains("no descendant executable leaf creates"),
            "{error:#}"
        );
    }

    #[test]
    fn provider_dependency_waves_order_greenfield_stages_and_reject_cycles_or_unknown_ids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        fs::create_dir_all(repo.join("src")).expect("create src");
        fs::create_dir_all(repo.join("tests")).expect("create tests");

        let spec =
            "- Define core schema types.\n- Implement engine logic.\n- Add integration tests.";
        let config = ProviderPlanningConfig::new("waves", "planner-model")
            .with_max_depth(3)
            .with_max_child_assignments(8)
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);

        // Provider emits stages out of topological order; MARS orders them deterministically.
        let out_of_order_plan = serde_json::json!({
            "assignments": [{
                "id": "greenfield-root",
                "task": "Coordinate staged greenfield build.",
                "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                "assigned_paths": [],
                "new_files": ["src/schema.py", "src/engine.py", "tests/test_engine.py"],
                "child_assignments": [
                    {
                        "id": "stage-tests",
                        "task": "Add integration tests.",
                        "fragment_ids": ["fragment-003"],
                        "assigned_paths": [],
                        "new_files": ["tests/test_engine.py"],
                        "depends_on": ["stage-impl"]
                    },
                    {
                        "id": "stage-impl",
                        "task": "Implement engine logic.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": ["src/engine.py"],
                        "depends_on": ["stage-schema"]
                    },
                    {
                        "id": "stage-schema",
                        "task": "Define core schema types.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/schema.py"]
                    }
                ]
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("waves-proposal", &out_of_order_plan)
            .expect("script out-of-order waves");
        let session = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect("DAG-ordered waves must validate");
        let child_ids = session.provider_assignment_tree()[0]
            .child_assignments
            .iter()
            .map(|child| child.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(child_ids, vec!["stage-schema", "stage-impl", "stage-tests"]);
        assert_eq!(
            session.dependency_waves(),
            &[
                vec!["greenfield-root".to_string(), "stage-schema".to_string()],
                vec!["stage-impl".to_string()],
                vec!["stage-tests".to_string()],
            ]
        );
        assert_eq!(
            session.assignment_dependencies().get("stage-impl"),
            Some(&vec!["stage-schema".to_string()])
        );
        assert_eq!(
            session.assignment_dependencies().get("stage-tests"),
            Some(&vec!["stage-impl".to_string()])
        );

        // Cyclic dependency graph must fail closed.
        let cyclic_plan = serde_json::json!({
            "assignments": [
                {
                    "id": "a",
                    "task": "Stage A.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/schema.py"],
                    "depends_on": ["b"]
                },
                {
                    "id": "b",
                    "task": "Stage B.",
                    "fragment_ids": ["fragment-002", "fragment-003"],
                    "assigned_paths": [],
                    "new_files": ["src/engine.py"],
                    "depends_on": ["a"]
                }
            ]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("waves-proposal", &cyclic_plan)
            .expect("script cycle");
        let error = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect_err("dependency cycle must fail closed");
        assert!(format!("{error:#}").contains("cycle"), "{error:#}");

        // Unknown dependency ID must fail closed.
        let unknown_dep_plan = serde_json::json!({
            "assignments": [{
                "id": "only",
                "task": "Stage only.",
                "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                "assigned_paths": [],
                "new_files": ["src/schema.py"],
                "depends_on": ["nonexistent"]
            }]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("waves-proposal", &unknown_dep_plan)
            .expect("script unknown dep");
        let error = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect_err("unknown depends_on id must fail closed");
        assert!(
            format!("{error:#}").contains("unknown assignment 'nonexistent'"),
            "{error:#}"
        );
    }

    #[test]
    fn provider_subtree_refinement_merges_children_within_envelope_and_rejects_escape() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        git2::Repository::init(repo).expect("init repo");
        fs::create_dir_all(repo.join("src")).expect("create src");
        fs::create_dir_all(repo.join("tests")).expect("create tests");

        let spec = "- Build core types.\n- Build implementation.\n- Add tests.";
        let config = ProviderPlanningConfig::new("refine", "planner-model")
            .with_max_depth(3)
            .with_max_child_assignments(8)
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);

        let initial_plan = serde_json::json!({
            "assignments": [{
                "id": "coarse-root",
                "task": "Coordinate full greenfield package.",
                "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                "assigned_paths": [],
                "new_files": ["src/types.py", "src/impl.py", "tests/test_impl.py"],
                "needs_refinement": true
            }]
        });
        let refined_children = serde_json::json!({
            "assignments": [
                {
                    "id": "stage-types",
                    "task": "Create src/types.py.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/types.py"]
                },
                {
                    "id": "stage-impl",
                    "task": "Create src/impl.py.",
                    "fragment_ids": ["fragment-002"],
                    "assigned_paths": [],
                    "new_files": ["src/impl.py"],
                    "depends_on": ["stage-types"]
                },
                {
                    "id": "stage-tests",
                    "task": "Create tests/test_impl.py.",
                    "fragment_ids": ["fragment-003"],
                    "assigned_paths": [],
                    "new_files": ["tests/test_impl.py"],
                    "depends_on": ["stage-impl"]
                }
            ]
        });
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("refine-proposal", &initial_plan)
            .expect("script initial");
        provider
            .push_json_response("refine-refine-01-coarse-root", &refined_children)
            .expect("script refinement");

        let mut session = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut provider, &config)
        })
        .expect("initial coarse plan");
        assert!(session.refinement_requested_ids().contains("coarse-root"));

        with_index_inventory_for_test(|| {
            refine_provider_subtree_with_provider(
                repo,
                &mut session,
                "coarse-root",
                1,
                &mut provider,
                &config,
            )
        })
        .expect("refinement merges cleanly");
        assert!(session.refinement_requested_ids().is_empty());
        assert_eq!(
            session.provider_assignment_tree()[0]
                .child_assignments
                .len(),
            3
        );
        assert_eq!(session.dependency_waves().len(), 3);

        // Escaping parent scope during refinement must fail closed.
        let mut escape_provider = FakeProvider::new("fake-planner", "planner-model");
        escape_provider
            .push_json_response("refine-proposal", &initial_plan)
            .expect("script initial");
        escape_provider
            .push_json_response(
                "refine-refine-01-coarse-root",
                &serde_json::json!({
                    "assignments": [{
                        "id": "escaped",
                        "task": "Escape parent scope.",
                        "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                        "assigned_paths": [],
                        "new_files": ["src/outside.py"]
                    }]
                }),
            )
            .expect("script escape");
        let mut escape_session = with_index_inventory_for_test(|| {
            propose_task_decomposition_with_provider(repo, "", spec, &mut escape_provider, &config)
        })
        .expect("initial coarse plan");
        let error = with_index_inventory_for_test(|| {
            refine_provider_subtree_with_provider(
                repo,
                &mut escape_session,
                "coarse-root",
                1,
                &mut escape_provider,
                &config,
            )
        })
        .expect_err("refined child escaping parent scope must fail closed");
        assert!(
            format!("{error:#}").contains("outside parent 'coarse-root' scope"),
            "{error:#}"
        );
    }

    #[test]
    fn mixed_fragment_with_explicit_subject_creation_and_existing_files_succeeds_and_assesses_routing(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        let repository = git2::Repository::init(repo)?;
        write_file(
            repo,
            "src/repo_semantic.rs",
            "pub mod rust;\npub fn adapter_for(path: &str) -> bool { !path.is_empty() }\n",
        );
        write_file(
            repo,
            "src/repo_semantic/rust.rs",
            "pub fn parse_rust() {}\n",
        );
        write_file(repo, "src/merge_semantic.rs", "pub fn merge_files() {}\n");
        commit_all_test_files(&repository, "Initial semantic fixture");

        let goal = "Add a C/C++ adapter in src/repo_semantic/cpp.rs and register it in src/repo_semantic.rs and src/merge_semantic.rs.";
        let first = with_index_inventory_for_test(|| propose_task_decomposition(repo, "", goal))?;
        let second = with_index_inventory_for_test(|| propose_task_decomposition(repo, "", goal))?;
        assert_eq!(first, second);
        assert!(
            first.coverage_gaps.is_empty(),
            "unexpected coverage gaps: {:?}",
            first.coverage_gaps
        );
        assert!(!first.diagnostics.degraded, "{:?}", first.diagnostics);
        assert_eq!(first.assignments.len(), 1);
        assert_eq!(
            first.assignments[0].assigned_paths,
            vec![
                PathBuf::from("src/merge_semantic.rs"),
                PathBuf::from("src/repo_semantic/cpp.rs"),
                PathBuf::from("src/repo_semantic.rs"),
            ]
        );
        assert!(!repo.join("src/repo_semantic/cpp.rs").exists());

        let document = with_index_inventory_for_test(|| {
            crate::supervise::supervisor_plan_document_from_goal_spec(repo, "", goal)
        })?;
        assert!(
            document.get("task_routing_assessment").is_some(),
            "expected task_routing_assessment in plan document: {document}"
        );
        let assignments = document["assignments"]
            .as_array()
            .expect("plan assignments array");
        assert!(
            assignments.iter().any(|assignment| {
                assignment["phase"] == "execution"
                    && assignment["assigned_paths"]
                        == serde_json::json!([
                            "src/merge_semantic.rs",
                            "src/repo_semantic/cpp.rs",
                            "src/repo_semantic.rs"
                        ])
            }),
            "expected execution assignment with mixed existing and new paths: {document}"
        );
        Ok(())
    }

    #[test]
    fn mixed_fragment_with_explicit_file_creation_directive_succeeds_deterministically(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        let repository = git2::Repository::init(repo)?;
        write_file(repo, "src/repo_semantic.rs", "pub mod rust;\n");
        write_file(
            repo,
            "src/repo_semantic/rust.rs",
            "pub fn parse_rust() {}\n",
        );
        commit_all_test_files(&repository, "Initial semantic fixture");

        for (goal, expected) in [
            (
                "Create a new file at src/repo_semantic/cpp.rs and update src/repo_semantic.rs.",
                vec![
                    PathBuf::from("src/repo_semantic/cpp.rs"),
                    PathBuf::from("src/repo_semantic.rs"),
                ],
            ),
            (
                "Create new file `src/repo_semantic/cpp.rs` and update `src/repo_semantic.rs`.",
                vec![
                    PathBuf::from("src/repo_semantic/cpp.rs"),
                    PathBuf::from("src/repo_semantic.rs"),
                ],
            ),
            (
                "Update src/repo_semantic.rs and implement the C/C++ adapter at src/repo_semantic/cpp.rs.",
                vec![
                    PathBuf::from("src/repo_semantic/cpp.rs"),
                    PathBuf::from("src/repo_semantic.rs"),
                ],
            ),
            (
                "Add a C/C++ adapter in src/repo_semantic/cpp.rs, create a new file at src/repo_semantic/cpp_tests.rs, and register it in src/repo_semantic.rs.",
                vec![
                    PathBuf::from("src/repo_semantic/cpp.rs"),
                    PathBuf::from("src/repo_semantic/cpp_tests.rs"),
                    PathBuf::from("src/repo_semantic.rs"),
                ],
            ),
        ] {
            let first =
                with_index_inventory_for_test(|| propose_task_decomposition(repo, "", goal))?;
            let second =
                with_index_inventory_for_test(|| propose_task_decomposition(repo, "", goal))?;
            assert_eq!(first, second, "{goal}");
            assert!(
                first.coverage_gaps.is_empty(),
                "{goal}: {:?}",
                first.coverage_gaps
            );
            assert_eq!(first.assignments.len(), 1, "{goal}");
            assert_eq!(first.assignments[0].assigned_paths, expected, "{goal}");
        }
        Ok(())
    }

    #[test]
    fn creatable_fragment_paths_fail_closed_for_missing_parents_protected_dirs_and_traversal(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        let repository = git2::Repository::init(repo)?;
        write_file(repo, "src/repo_semantic.rs", "pub mod rust;\n");
        write_file(
            repo,
            "src/repo_semantic/rust.rs",
            "pub fn parse_rust() {}\n",
        );
        commit_all_test_files(&repository, "Initial semantic fixture");
        for dir in [".mars", ".agents", ".github/workflows", "target"] {
            fs::create_dir_all(repo.join(dir))?;
        }
        let nested = repo.join("vendor/nested");
        git2::Repository::init(&nested)?;

        let files = vec![
            PathBuf::from("src/repo_semantic.rs"),
            PathBuf::from("src/repo_semantic/rust.rs"),
        ];
        for (goal, rejected_target) in [
            (
                "Add a C/C++ adapter in src/nonexistent/cpp.rs.",
                "src/nonexistent/cpp.rs",
            ),
            (
                "Add a C/C++ adapter in src/nonexistent/cpp.rs and register it in src/repo_semantic.rs.",
                "src/nonexistent/cpp.rs",
            ),
            (
                "Create a new file at src/nonexistent/cpp.rs and update src/repo_semantic.rs.",
                "src/nonexistent/cpp.rs",
            ),
            (
                "Add a C/C++ adapter in .git/foo.rs and register it in src/repo_semantic.rs.",
                ".git/foo.rs",
            ),
            (
                "Create a new file at .mars/foo.rs and update src/repo_semantic.rs.",
                ".mars/foo.rs",
            ),
            (
                "Create a new file at .agents/foo.rs and update src/repo_semantic.rs.",
                ".agents/foo.rs",
            ),
            (
                "Add a C/C++ adapter in .agents/foo.rs and register it in src/repo_semantic.rs.",
                ".agents/foo.rs",
            ),
            (
                "Create a new file at .github/workflows/ci.yml and update src/repo_semantic.rs.",
                ".github/workflows/ci.yml",
            ),
            (
                "Add a C/C++ adapter in target/foo.rs and register it in src/repo_semantic.rs.",
                "target/foo.rs",
            ),
            (
                "Add a C/C++ adapter in ../escape.rs and register it in src/repo_semantic.rs.",
                "../escape.rs",
            ),
            (
                "Create a new file at src/../escape.rs and update src/repo_semantic.rs.",
                "src/../escape.rs",
            ),
            (
                "Create a new file at ./src/repo_semantic/cpp.rs and update src/repo_semantic.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Add a C/C++ adapter in vendor/nested/cpp.rs and register it in src/repo_semantic.rs.",
                "vendor/nested/cpp.rs",
            ),
        ] {
            let result = if goal.contains("vendor/nested") {
                propose_task_decomposition_from_inventory(
                    repo,
                    task_spec_fragments("", goal)?,
                    "",
                    goal,
                    PlanningFileInventory {
                        files: files.clone(),
                        nested_repository_boundaries: vec![PathBuf::from("vendor/nested")],
                    },
                    TaskPathProposalDiagnostics::default(),
                )
            } else {
                decompose_with_test_inventory(repo, "", goal, files.clone())
            };
            let error = result.expect_err(&format!("must fail closed for {goal}"));
            assert!(
                error.to_string().contains(&format!("'{rejected_target}'")),
                "{goal}: {error}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn creatable_fragment_paths_fail_closed_for_symlinked_parent_directories() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside)?;
        let repository = git2::Repository::init(&repo)?;
        write_file(&repo, "src/repo_semantic.rs", "pub mod rust;\n");
        write_file(
            &repo,
            "src/repo_semantic/rust.rs",
            "pub fn parse_rust() {}\n",
        );
        commit_all_test_files(&repository, "Initial semantic fixture");
        symlink(&outside, repo.join("src/outside_link"))?;
        symlink(repo.join("src/repo_semantic"), repo.join("src/inside_link"))?;

        let files = vec![
            PathBuf::from("src/repo_semantic.rs"),
            PathBuf::from("src/repo_semantic/rust.rs"),
        ];
        for (goal, rejected_target) in [
            (
                "Add a C/C++ adapter in src/outside_link/cpp.rs and register it in src/repo_semantic.rs.",
                "src/outside_link/cpp.rs",
            ),
            (
                "Create a new file at src/inside_link/cpp.rs and update src/repo_semantic.rs.",
                "src/inside_link/cpp.rs",
            ),
        ] {
            let error = decompose_with_test_inventory(&repo, "", goal, files.clone())
                .expect_err(&format!("symlinked parent must fail closed for {goal}"));
            assert!(
                error.to_string().contains(&format!("'{rejected_target}'")),
                "{goal}: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn creatable_fragment_paths_fail_closed_for_typos_and_non_creation_intents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        write_file(repo, "src/repo_semantic.rs", "pub mod rust;\n");
        write_file(
            repo,
            "src/repo_semantic/rust.rs",
            "pub fn parse_rust() {}\n",
        );
        let files = vec![
            PathBuf::from("src/repo_semantic.rs"),
            PathBuf::from("src/repo_semantic/rust.rs"),
        ];

        for (goal, rejected_target) in [
            (
                "Fix the C/C++ adapter in src/repo_semantic/cppp.rs.",
                "src/repo_semantic/cppp.rs",
            ),
            (
                "Update src/repo_semantic/missing.rs.",
                "src/repo_semantic/missing.rs",
            ),
            (
                "Modify the C/C++ adapter in src/repo_semantic/missing.rs.",
                "src/repo_semantic/missing.rs",
            ),
            (
                "Refactor the C/C++ adapter in src/repo_semantic/missing.rs.",
                "src/repo_semantic/missing.rs",
            ),
            (
                "Check the C/C++ adapter in src/repo_semantic/missing.rs.",
                "src/repo_semantic/missing.rs",
            ),
            (
                "Inspect how to add a C/C++ adapter in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Do not create a new file at src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Do not update src/repo_semantic.rs or add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "You are not allowed to add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "You are not allowed to create a new file at src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Do not under any circumstances add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Do not under any circumstances create a new file at src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Please inspect how to add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Please inspect how to create a new file at src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Check how to add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Check how to create a new file at src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Add a parser like the one in src/repo_semantc.rs.",
                "src/repo_semantc.rs",
            ),
            (
                "Add a test for the bug reported in src/repo_semantc.rs.",
                "src/repo_semantc.rs",
            ),
            (
                "Add a C/C++ adapter in src/repo_semantic/cpp.rs and register it in src/repo_semantic/typo.rs.",
                "src/repo_semantic/typo.rs",
            ),
            (
                "Add a C/C++ adapter in cppp.rs and register it in src/repo_semantic.rs.",
                "cppp.rs",
            ),
            (
                "Add a helper to src/repo_semantic/missing.rs.",
                "src/repo_semantic/missing.rs",
            ),
            (
                "Add error handling in src/repo_semantc.rs.",
                "src/repo_semantc.rs",
            ),
            (
                "Add a null check in src/repo_semantc.rs.",
                "src/repo_semantc.rs",
            ),
            (
                "Add a test for the crash in src/repo_semantc.rs.",
                "src/repo_semantc.rs",
            ),
            (
                "Add a parser in src/repo_semantic/cpp.rs はしないでください。",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "Add a parser in src/repo_semantic/cpp.rs\u{2028}Do not create it.",
                "src/repo_semantic/cpp.rs",
            ),
        ] {
            let error = decompose_with_test_inventory(repo, "", goal, files.clone())
                .expect_err(&format!("non-creation intent must fail closed for {goal}"));
            assert!(
                error.to_string().contains(&format!("'{rejected_target}'")),
                "{goal}: {error}"
            );
        }

        for (title, body, rejected_target) in [
            (
                "Add a C/C++ adapter in src/repo_semantic/cpp.rs.",
                "Do not create any new files.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "",
                "## Non-goals\n\n- Add a C/C++ adapter in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "",
                "Do not do any of the following:\n- Add a parser in src/repo_semantic/cpp.rs.",
                "src/repo_semantic/cpp.rs",
            ),
            (
                "",
                "Add a parser in src/repo_semantic/cpp.rs.\n\nはしないでください。",
                "src/repo_semantic/cpp.rs",
            ),
        ] {
            let error = decompose_with_test_inventory(repo, title, body, files.clone()).expect_err(
                &format!(
                    "cross-fragment blocker must fail closed for title={title:?} body={body:?}"
                ),
            );
            assert!(
                error.to_string().contains(&format!("'{rejected_target}'")),
                "title={title:?} body={body:?}: {error}"
            );
        }

        // Distinct header/source pairs with identical stems and different extensions
        // (e.g. cpp.h beside cpp.c) remain creatable, while true sibling stem typos
        // (repo_semantc.rs beside repo_semantic.rs) still fail closed.
        write_file(
            repo,
            "src/repo_semantic/cpp.c",
            "int parse_cpp(void) { return 0; }\n",
        );
        let files_with_c = vec![
            PathBuf::from("src/repo_semantic.rs"),
            PathBuf::from("src/repo_semantic/rust.rs"),
            PathBuf::from("src/repo_semantic/cpp.c"),
        ];
        let header_proposal = decompose_with_test_inventory(
            repo,
            "Add a C/C++ header in src/repo_semantic/cpp.h.",
            "Do not change any other files.",
            files_with_c.clone(),
        )?;
        assert!(
            header_proposal.coverage_gaps.is_empty(),
            "unexpected coverage gaps for cpp.h beside cpp.c: {:?}",
            header_proposal.coverage_gaps
        );
        assert_eq!(header_proposal.assignments.len(), 1);
        assert_eq!(
            header_proposal.assignments[0].assigned_paths,
            vec![PathBuf::from("src/repo_semantic/cpp.h")]
        );
        let typo_error = decompose_with_test_inventory(
            repo,
            "",
            "Add a parser in src/repo_semantc.rs.",
            files_with_c,
        )
        .expect_err("sibling stem typo src/repo_semantc.rs must fail closed");
        assert!(
            typo_error.to_string().contains("'src/repo_semantc.rs'"),
            "{typo_error}"
        );
        Ok(())
    }

    #[test]
    fn explicit_new_file_creation_preserves_question_content_dotfiles_and_literal_prefixes(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path();
        git2::Repository::init(repo)?;
        fs::create_dir_all(repo.join("docs"))?;

        let files = BTreeSet::new();
        for (goal, expected_path) in [
            (
                "Create a new file named faq.md containing exactly one line: Why?",
                "faq.md",
            ),
            ("Create a new file named .gitignore.", ".gitignore"),
            ("Then create a new file named x.md.", "x.md"),
            (
                "In the docs folder, create a new file named docs/x.md.",
                "docs/x.md",
            ),
        ] {
            let assignment = authoritative_new_file_creation_assignment(
                repo,
                goal,
                "",
                &[TaskSpecFragment {
                    id: "fragment-001".to_string(),
                    text: goal.to_string(),
                }],
                &files,
                &[],
            )
            .unwrap_or_else(|| panic!("expected literal new-file assignment for {goal}"));
            assert_eq!(
                assignment.assigned_paths,
                vec![PathBuf::from(expected_path)],
                "{goal}"
            );
        }
        Ok(())
    }

    #[test]
    fn default_provider_planning_config_uses_protocol_backstop_and_honors_explicit_caps() {
        let default_config = ProviderPlanningConfig::new("protocol-default", "planner-model");
        assert_eq!(
            default_config.max_child_assignments,
            crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS
        );
        assert!(
            validate_provider_planning_config(&default_config).is_ok(),
            "protocol backstop default must pass provider planning config validation"
        );

        let explicit = default_config.clone().with_max_child_assignments(2);
        assert_eq!(explicit.max_child_assignments, 2);
        assert!(validate_provider_planning_config(&explicit).is_ok());

        let zero = default_config.clone().with_max_child_assignments(0);
        assert!(validate_provider_planning_config(&zero).is_err());

        let above_backstop = default_config
            .with_max_child_assignments(TASK_PROPOSAL_MAX_ASSIGNMENTS.saturating_add(1));
        assert!(validate_provider_planning_config(&above_backstop).is_err());
    }
}
