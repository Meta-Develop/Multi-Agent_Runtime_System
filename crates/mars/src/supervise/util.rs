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

pub(super) fn is_python_non_rust_paths(paths: &[PathBuf]) -> bool {
    let has_python = paths.iter().any(|path| {
        matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("py" | "pyi")
        )
    });
    let has_rust = paths.iter().any(|path| {
        matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("rs")
        ) || matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("Cargo.toml" | "Cargo.lock")
        )
    });
    has_python && !has_rust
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
/// emitted by `repo_semantic::python` / `planning`) with `py::` when
/// `assigned_paths` is a Python-containing non-Rust scope (at least one
/// `.py`/`.pyi` file and no `.rs` or Cargo manifest files, allowing companion
/// config/docs such as `.toml` or `.md`). Pure Rust and Rust+Python mixed
/// scopes keep Rust `crate::` normalization so PyO3 Rust modules named `py`
/// still normalize to `crate::py::...`.
pub(super) fn normalize_semantic_modules_for_paths(
    values: &[String],
    assigned_paths: &[PathBuf],
) -> Vec<String> {
    if !is_python_non_rust_paths(assigned_paths) {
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

/// Fold `.` separators inside a crate-rooted collision key to `::` so dotted
/// module declarations (for example `crate::pkg.sub` on a mixed Rust+Python
/// scope) collide safely with Python-normalized `py::pkg::sub` / `crate::pkg::sub`
/// and hierarchy checks (`pkg` vs `pkg.sub`). Used for collision/hierarchy
/// checks only; report matching remains strict via `ParsedSemanticModule`.
fn fold_dotted_collision_key(crate_key: &str) -> Option<String> {
    if !crate_key.contains('.') {
        return None;
    }
    let segments = crate_key
        .split("::")
        .flat_map(|part| part.split('.'))
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("::"))
}

/// Canonical collision keys for a normalized semantic module. Always includes
/// the crate-rooted form (`py::foo` -> `crate::py::foo`) so Python-tagged
/// modules still collide with Rust PyO3 modules named `py`, plus a `.`-to-`::`
/// folded crate key (`crate::pkg.sub` -> `crate::pkg::sub`) for safe-side
/// collision and hierarchy detection across dotted and `::` declarations.
/// Explicit Python modules (`py::...` / `python::...`) also include both their
/// canonical `py::...` key (with `.` normalized to `::`) and their unprefixed
/// `crate::...` key (`py::pkg` -> `crate::pkg`) so safe-side collision and
/// hierarchy detection hold across Python-only, mixed, and Rust scopes.
pub(super) fn semantic_module_collision_keys(module: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    if let Some(crate_key) = canonical_semantic_path(module, true) {
        if let Some(folded) = fold_dotted_collision_key(&crate_key) {
            keys.insert(folded);
        }
        keys.insert(crate_key);
    }
    if let Some(parsed) = parse_semantic_module(module) {
        if parsed.language == SemanticModuleLanguage::Python {
            if let Some(python_key) = parsed.python_key() {
                keys.insert(format!("py::{python_key}"));
                keys.insert(format!("crate::{python_key}"));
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

/// Check whether `reported` semantic modules match `declared` either verbatim
/// (possibly reordered) or via an unambiguous 1-to-1 language-preserving
/// canonical bijection (for example, Python `math_ops` or `pkg.sub` matching
/// `py::math_ops` or `py::pkg::sub`, or Rust `alpha` matching `crate::alpha`).
/// Cross-language matches (`py::`/`python::` vs `crate::`), dot-separated Rust
/// names, and missing, extra, mismatched, invalid, or ambiguous entries fail
/// closed.
pub(super) fn semantic_modules_match_declared(reported: &[String], declared: &[String]) -> bool {
    if reported == declared {
        return true;
    }
    if reported.len() != declared.len() {
        return false;
    }
    let reported_set = reported.iter().collect::<BTreeSet<_>>();
    let declared_set = declared.iter().collect::<BTreeSet<_>>();
    if reported_set == declared_set {
        return true;
    }
    let Some(parsed_declared) = declared
        .iter()
        .map(|item| parse_semantic_module(item))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let Some(parsed_reported) = reported
        .iter()
        .map(|item| parse_semantic_module(item))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let mut matched_declared = vec![0usize; parsed_declared.len()];
    for rep in &parsed_reported {
        let mut matched_index = None;
        for (index, dec) in parsed_declared.iter().enumerate() {
            if semantic_module_matches(rep, dec) && matched_index.replace(index).is_some() {
                return false;
            }
        }
        let Some(index) = matched_index else {
            return false;
        };
        matched_declared[index] += 1;
    }
    !matched_declared.into_iter().any(|count| count != 1)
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

#[cfg(test)]
mod semantic_module_tests {
    use super::*;

    #[test]
    fn semantic_module_collision_keys_cover_python_mixed_and_rust_scopes() {
        assert_eq!(
            semantic_module_collision_keys("py::pkg"),
            vec![
                "crate::pkg".to_string(),
                "crate::py::pkg".to_string(),
                "py::pkg".to_string(),
            ]
        );
        assert_eq!(
            semantic_module_collision_keys("python::pkg::sub"),
            vec![
                "crate::pkg::sub".to_string(),
                "crate::python::pkg::sub".to_string(),
                "py::pkg::sub".to_string(),
            ]
        );
        assert_eq!(
            semantic_module_collision_keys("crate::pkg"),
            vec!["crate::pkg".to_string()]
        );
        assert_eq!(
            semantic_module_collision_keys("crate::pkg.sub"),
            vec!["crate::pkg.sub".to_string(), "crate::pkg::sub".to_string(),]
        );
    }

    #[test]
    fn dotted_mixed_scope_collides_with_python_scope_while_report_matching_stays_strict() {
        let worker_a = normalize_semantic_modules_for_paths(
            &["pkg.sub".to_string()],
            &[PathBuf::from("a.py")],
        );
        let worker_b = normalize_semantic_modules_for_paths(
            &["pkg.sub".to_string()],
            &[PathBuf::from("b.py"), PathBuf::from("src/lib.rs")],
        );
        assert_eq!(worker_a, vec!["py::pkg::sub".to_string()]);
        assert_eq!(worker_b, vec!["crate::pkg.sub".to_string()]);
        let keys_a = semantic_module_collision_keys(&worker_a[0])
            .into_iter()
            .collect::<BTreeSet<_>>();
        let keys_b = semantic_module_collision_keys(&worker_b[0])
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert!(
            !keys_a.is_disjoint(&keys_b),
            "dotted mixed-scope key {keys_b:?} must intersect Python-scope key {keys_a:?}"
        );
        // Report matching remains strictly language-preserving and rejects dotted Rust names.
        assert!(!semantic_modules_match_declared(
            &["pkg.sub".to_string()],
            &["crate::pkg::sub".to_string()],
        ));
    }

    #[test]
    fn python_non_rust_scope_normalization_includes_companion_docs_and_config() {
        let py_with_docs = vec![
            PathBuf::from("math_ops.py"),
            PathBuf::from("README.md"),
            PathBuf::from("pyproject.toml"),
        ];
        assert!(is_python_non_rust_paths(&py_with_docs));
        assert_eq!(
            normalize_semantic_modules_for_paths(
                &["math_ops".to_string(), "pkg::sub".to_string()],
                &py_with_docs,
            ),
            vec!["py::math_ops".to_string(), "py::pkg::sub".to_string()]
        );

        let rust_and_python = vec![PathBuf::from("src/lib.rs"), PathBuf::from("bindings.py")];
        assert!(!is_python_non_rust_paths(&rust_and_python));
        assert_eq!(
            normalize_semantic_modules_for_paths(&["py::bindings".to_string()], &rust_and_python),
            vec!["crate::py::bindings".to_string()]
        );

        let cargo_and_python = vec![PathBuf::from("Cargo.toml"), PathBuf::from("bindings.py")];
        assert!(!is_python_non_rust_paths(&cargo_and_python));
    }

    #[test]
    fn semantic_modules_match_declared_handles_canonical_python_and_rejects_mismatches() {
        let declared = vec!["py::math_ops".to_string(), "py::pkg::sub".to_string()];
        assert!(semantic_modules_match_declared(
            &["pkg.sub".to_string(), "math_ops".to_string()],
            &declared,
        ));
        assert!(!semantic_modules_match_declared(
            &["pkg.other".to_string(), "math_ops".to_string()],
            &declared,
        ));
        assert!(!semantic_modules_match_declared(
            &["crate::math_ops".to_string(), "py::pkg::sub".to_string()],
            &declared,
        ));
    }
}
