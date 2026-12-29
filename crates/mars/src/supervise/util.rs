use super::*;

pub(super) fn discover_repo_root(repo_path: &Path) -> Result<PathBuf> {
    let repo = crate::git_repository::discover(repo_path)
        .with_context(|| format!("failed to discover repository from {}", repo_path.display()))?;
    repo.workdir()
        .map(Path::to_path_buf)
        .context("repository command requires a non-bare repository")
}

pub(super) fn run_dir(repo: &Path, run_id: &RunId) -> PathBuf {
    repo.join(".mars")
        .join("o2")
        .join("runs")
        .join(run_id.as_str())
}

pub(super) fn resolve_supervisor_run(repo: &Path, run_id: &RunId) -> Result<Option<SafeRoot>> {
    crate::artifacts::resolve_existing_run(repo, RunArtifactFamily::Supervise, run_id)
}

pub(super) fn supervisor_final_report_path(run_dir: &Path) -> PathBuf {
    run_dir.join("reports").join("supervisor-final.json")
}

pub(super) fn normalize_paths(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let paths = paths
        .into_iter()
        .map(normalize_repo_relative_path)
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    Ok(collapse_covered_paths(paths))
}

pub(super) fn collapse_covered_paths(paths: BTreeSet<PathBuf>) -> Vec<PathBuf> {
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

pub(super) fn normalize_agent_id(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        bail!("agent id cannot be empty");
    }
    if matches!(value, "." | "..") {
        bail!("agent id cannot be '.' or '..'");
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("agent id may only contain ASCII letters, digits, '.', '_' and '-'");
    }
    Ok(value.to_string())
}

pub(super) fn normalize_semantic_symbols(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter_map(|value| canonical_semantic_path(value, false))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(super) fn is_exclusively_python_paths(paths: &[PathBuf]) -> bool {
    !paths.is_empty()
        && paths.iter().all(|path| {
            matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("py" | "pyi")
            )
        })
}

pub(super) fn normalize_semantic_modules(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter_map(|value| canonical_semantic_path(value, true))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Normalize declared `semantic_modules` for an assignment or worker scope.
/// Preserves explicit Python language tags (`py::...` / `python::...`) and
/// tags unprefixed Python module paths (such as `math_ops` or `pkg::sub`
/// emitted by `repo_semantic::python` / `planning`) with `py::` ONLY when
/// `assigned_paths` consists exclusively of Python files (`.py` / `.pyi`).
/// All non-Python or mixed scopes keep Rust `crate::` normalization so PyO3
/// Rust modules named `py` still normalize to `crate::py::...`.
pub(super) fn normalize_semantic_modules_for_paths(
    values: &[String],
    assigned_paths: &[PathBuf],
) -> Vec<String> {
    if !is_exclusively_python_paths(assigned_paths) {
        return normalize_semantic_modules(values);
    }
    values
        .iter()
        .filter_map(|value| canonical_python_semantic_module(value))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn canonical_python_semantic_module(value: &str) -> Option<String> {
    let parts = value
        .trim()
        .split("::")
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.is_empty() {
        return None;
    }
    if parts[0] == "crate" {
        return Some(parts.join("::"));
    }
    if parts.len() > 1 && matches!(parts[0], "py" | "python") {
        return Some(parts.join("::"));
    }
    let segments = parts
        .iter()
        .flat_map(|part| part.split('.'))
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.is_empty() {
        return None;
    }
    Some(format!("py::{}", segments.join("::")))
}

/// Canonical collision keys for a normalized semantic module. Always includes
/// the crate-rooted form (`py::foo` -> `crate::py::foo`) so Python-tagged
/// modules still collide with Rust PyO3 modules named `py`. Explicit Python
/// modules (`py::...` / `python::...`) also include their canonical `py::...`
/// key (with `.` normalized to `::`) so `py::pkg` and `python::pkg::sub`
/// collide with each other.
pub(super) fn semantic_module_collision_keys(module: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    if let Some(crate_key) = canonical_semantic_path(module, true) {
        keys.insert(crate_key);
    }
    if let Some(parsed) = parse_semantic_module(module) {
        if parsed.language == SemanticModuleLanguage::Python {
            if let Some(python_key) = parsed.python_key() {
                keys.insert(format!("py::{python_key}"));
            }
        }
    }
    keys.into_iter().collect()
}

/// Canonical prefixes for module-vs-symbol overlap checks. Includes all
/// collision keys plus the unprefixed Python module path so `py::pkg`
/// collides with Python symbols like `pkg::helper`.
pub(super) fn semantic_module_symbol_collision_prefixes(module: &str) -> Vec<String> {
    let mut keys = semantic_module_collision_keys(module)
        .into_iter()
        .collect::<BTreeSet<_>>();
    if let Some(parsed) = parse_semantic_module(module) {
        if parsed.language == SemanticModuleLanguage::Python {
            if let Some(python_key) = parsed.python_key() {
                keys.insert(python_key);
            }
        }
    }
    keys.into_iter().collect()
}

fn canonical_semantic_path(value: &str, require_crate_root: bool) -> Option<String> {
    let mut parts = value
        .trim()
        .split("::")
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if parts.is_empty() {
        return None;
    }
    if require_crate_root && parts.first().is_some_and(|part| part != "crate") {
        parts.insert(0, "crate".to_string());
    }
    Some(parts.join("::"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SemanticModuleLanguage {
    Rust,
    Python,
    Unprefixed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedSemanticModule {
    language: SemanticModuleLanguage,
    raw_segments: Vec<String>,
}

impl ParsedSemanticModule {
    /// Rust module key (`::`-separated, never splitting on `.`). Only valid for
    /// explicit `crate::` or unprefixed modules without `.` in any segment.
    fn rust_key(&self) -> Option<String> {
        if self.language == SemanticModuleLanguage::Python {
            return None;
        }
        if self
            .raw_segments
            .iter()
            .any(|segment| segment.contains('.'))
        {
            return None;
        }
        Some(self.raw_segments.join("::"))
    }

    /// Python module key (normalizing `.` and `::` separators to `::`). Only
    /// valid for explicit `py::`/`python::` or unprefixed modules.
    fn python_key(&self) -> Option<String> {
        if self.language == SemanticModuleLanguage::Rust {
            return None;
        }
        let mut segments = Vec::new();
        for part in &self.raw_segments {
            for segment in part.split('.') {
                if segment.is_empty()
                    || segment
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                {
                    return None;
                }
                segments.push(segment);
            }
        }
        if segments.is_empty() {
            return None;
        }
        Some(segments.join("::"))
    }
}

/// Parse a declared or reported semantic module while preserving explicit
/// language tags (`crate::` vs `py::`/`python::`). Rejects empty inputs, empty
/// segments, whitespace inside segments, or control characters.
pub(super) fn parse_semantic_module(value: &str) -> Option<ParsedSemanticModule> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut colon_parts = trimmed.split("::").map(str::trim).collect::<Vec<_>>();
    if colon_parts.is_empty() || colon_parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    let language = if colon_parts.len() > 1 {
        match colon_parts[0] {
            "crate" => {
                colon_parts.remove(0);
                SemanticModuleLanguage::Rust
            }
            "py" | "python" => {
                colon_parts.remove(0);
                SemanticModuleLanguage::Python
            }
            _ => SemanticModuleLanguage::Unprefixed,
        }
    } else {
        SemanticModuleLanguage::Unprefixed
    };
    let mut raw_segments = Vec::with_capacity(colon_parts.len());
    for part in colon_parts {
        if part.is_empty() || part.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return None;
        }
        raw_segments.push(part.to_string());
    }
    if raw_segments.is_empty() {
        return None;
    }
    Some(ParsedSemanticModule {
        language,
        raw_segments,
    })
}

/// Check whether a reported semantic module matches a declared semantic module
/// without ever crossing explicit language tags (`py::`/`python::` vs `crate::`)
/// and without splitting Rust module names on `.`.
pub(super) fn semantic_module_matches(
    reported: &ParsedSemanticModule,
    declared: &ParsedSemanticModule,
) -> bool {
    match (reported.language, declared.language) {
        (
            SemanticModuleLanguage::Python | SemanticModuleLanguage::Unprefixed,
            SemanticModuleLanguage::Python,
        ) => reported
            .python_key()
            .zip(declared.python_key())
            .is_some_and(|(left, right)| left == right),
        (
            SemanticModuleLanguage::Rust | SemanticModuleLanguage::Unprefixed,
            SemanticModuleLanguage::Rust,
        )
        | (SemanticModuleLanguage::Unprefixed, SemanticModuleLanguage::Unprefixed) => reported
            .rust_key()
            .zip(declared.rust_key())
            .is_some_and(|(left, right)| left == right),
        _ => false,
    }
}

pub(super) fn normalize_spec_fragment_ids(values: Vec<String>) -> Result<Vec<String>> {
    if values.len() > MAX_SPEC_FRAGMENT_IDS {
        bail!(
            "spec fragment id count {} exceeds limit {}",
            values.len(),
            MAX_SPEC_FRAGMENT_IDS
        );
    }
    values
        .into_iter()
        .map(|value| {
            let value = value.trim();
            if value.is_empty() {
                bail!("spec fragment id cannot be empty");
            }
            if value.len() > MAX_SPEC_FRAGMENT_ID_BYTES {
                bail!(
                    "spec fragment id exceeds {} bytes",
                    MAX_SPEC_FRAGMENT_ID_BYTES
                );
            }
            if value.chars().any(char::is_control) {
                bail!("spec fragment id must not contain control characters");
            }
            Ok(value.to_string())
        })
        .collect::<Result<BTreeSet<_>>>()
        .map(BTreeSet::into_iter)
        .map(Iterator::collect)
}

pub(super) fn parent_auditor_id(assignment: &OrchestratorAssignment) -> String {
    format!("{}-review-auditor", assignment.id)
}

pub(super) fn review_lens_auditor_id(
    assignment: &OrchestratorAssignment,
    lens_index: usize,
) -> String {
    format!("{}-review-auditor-lens-{lens_index}", assignment.id)
}

pub(super) fn is_parent_auditor_id(assignment: &OrchestratorAssignment, id: &str) -> bool {
    if id == parent_auditor_id(assignment) {
        return true;
    }
    id.strip_prefix(&format!("{}-review-auditor-lens-", assignment.id))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

pub(super) fn owning_assignment_id_for_dispatch_subject<'a>(
    subject: &'a str,
    assignment_ids: &'a [String],
) -> &'a str {
    if let Some(assignment_id) = assignment_ids
        .iter()
        .find(|assignment_id| assignment_id.as_str() == subject)
    {
        return assignment_id;
    }
    assignment_ids
        .iter()
        .find(|assignment_id| {
            let Some(suffix) = subject.strip_prefix(assignment_id.as_str()) else {
                return false;
            };
            suffix == "-review-auditor"
                || suffix
                    .strip_prefix("-review-auditor-lens-")
                    .is_some_and(|index| {
                        !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
                    })
        })
        .map(String::as_str)
        .unwrap_or(subject)
}

pub(super) fn path_is_covered_by_claim(path: &Path, claim: &Path) -> bool {
    path == claim || path.starts_with(claim)
}

pub(crate) fn validate_max_concurrent_children(max_concurrent_children: usize) -> Result<()> {
    if max_concurrent_children == 0 {
        bail!("--max-concurrent-children must be at least 1");
    }
    Ok(())
}

pub(super) fn display_paths(paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        return "<none>".to_string();
    }
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn display_strings(values: &[String]) -> String {
    if values.is_empty() {
        return "<none>".to_string();
    }
    values.join(", ")
}

pub(super) fn display_command_identities(commands: &[(Vec<String>, PathBuf)]) -> String {
    if commands.is_empty() {
        return "<none>".to_string();
    }
    commands
        .iter()
        .map(|(command, cwd)| format!("{} @ {}", display_strings(command), cwd.display()))
        .collect::<Vec<_>>()
        .join("; ")
}

pub(super) fn path_relative_to(repo: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(repo)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn default_schema_version() -> u32 {
    SUPERVISOR_SCHEMA_VERSION
}

pub(super) fn default_max_depth() -> u8 {
    2
}

pub(super) fn default_max_child_assignments() -> usize {
    DEFAULT_MAX_CHILD_ASSIGNMENTS
}

pub(super) fn default_max_child_retries() -> u8 {
    DEFAULT_MAX_CHILD_RETRIES
}

pub(super) fn default_max_gate_corrections() -> u8 {
    DEFAULT_MAX_GATE_CORRECTIONS
}

pub(super) fn default_child_timeout_seconds() -> u64 {
    DEFAULT_CHILD_TIMEOUT_SECONDS
}

pub(super) fn default_consultant_runtime() -> String {
    "fake".to_string()
}

pub(super) fn default_max_consultations() -> u32 {
    2
}

pub(super) fn child_orchestrator_role() -> AgentRole {
    AgentRole::ChildOrchestrator
}

pub(super) fn worker_role() -> AgentRole {
    AgentRole::Worker
}

pub fn generated_run_id() -> Result<RunId> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX epoch")?
        .as_secs();
    RunId::new(format!("o2-{now}"))
}
