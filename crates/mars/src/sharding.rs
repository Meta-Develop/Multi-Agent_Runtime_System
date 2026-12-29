//! Deterministic exploration contracts over immutable Git objects.
use crate::artifacts::state_auth::sha256_hex;
use crate::sync::normalize_repo_relative_path;
use anyhow::{bail, ensure, Context, Result};
use git2::{ObjectType, Oid, Repository, Tree};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub(crate) const GOAL_KIND: &str = "sharded_exploration";
pub(crate) const ASSIGNMENT_PREFIX: &str = "exploration-shard-";
const MAX_SHARDS: usize = 128;
const MAX_FILES_PER_SHARD: usize = 32;
const MAX_SYMBOLS_PER_SHARD: usize = 128;
const MAX_COORDINATE_BYTES_PER_SHARD: usize = 8192;
const MAX_SHARD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHARD_LINES: u64 = 100_000;
const MAX_TREE_ENTRIES: usize = 100_000;
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShardStrategy {
    Locality,
    #[default]
    Semantic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationRole {
    #[default]
    Researcher,
    Auditor,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShardedGoal {
    pub kind: String,
    pub task: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_since_oid: Option<String>,
    /// Shell-style repository-relative patterns. * and ? stay inside a segment.
    /// A complete ** segment matches any number of segments.
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default)]
    pub strategy: ShardStrategy,
    #[serde(default)]
    pub role: ExplorationRole,
    #[serde(default = "default_shard_ceiling")]
    pub max_shards: usize,
    #[serde(default = "default_byte_budget")]
    pub max_bytes_per_shard: u64,
    #[serde(default = "default_line_budget")]
    pub max_lines_per_shard: u64,
    #[serde(default = "default_token_budget")]
    pub hard_tokens: usize,
    /// Opt-in Phase 1 bounded peer-advisory sharing across concurrent researcher shards.
    #[serde(default, skip_serializing_if = "is_false")]
    pub peer_advisory_sharing: bool,
    /// Optional tighter bounds for the opt-in peer-advisory wave channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_advisory_limits: Option<crate::messaging::PeerAdvisoryLimits>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_shard_ceiling() -> usize {
    32
}
fn default_byte_budget() -> u64 {
    64 * 1024
}
fn default_line_budget() -> u64 {
    1_600
}
fn default_token_budget() -> usize {
    4_000_000
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShardTarget {
    #[serde(serialize_with = "crate::merge::serialize_path")]
    pub path: PathBuf,
    pub blob_oid: String,
    pub bytes: u64,
    pub lines: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationShard {
    pub id: String,
    pub targets: Vec<ShardTarget>,
}

impl ExplorationShard {
    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.targets
            .iter()
            .map(|target| target.path.clone())
            .collect()
    }

    pub(crate) fn symbols(&self) -> Vec<String> {
        self.targets
            .iter()
            .flat_map(|target| target.symbol_ids.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShardManifest {
    pub version: u32,
    pub snapshot_oid: String,
    pub strategy_used: ShardStrategy,
    pub shard_count: usize,
    pub shards: Vec<ExplorationShard>,
    pub(crate) goal: ShardedGoal,
    /// Content address for portable previews. Run evidence binds the manifest
    /// to the repository's authenticated plan and checkpoint.
    pub sha256: String,
}

pub(crate) fn is_sharded_goal(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|value| {
            value
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .map(|kind| kind == GOAL_KIND)
        })
        .unwrap_or(false)
}

pub(crate) fn parse_goal(text: &str) -> Result<Option<ShardedGoal>> {
    if !is_sharded_goal(text) {
        return Ok(None);
    }
    Ok(Some(
        serde_json::from_str(text).context("invalid sharded exploration goal")?,
    ))
}

impl ShardedGoal {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.kind == GOAL_KIND && !self.task.trim().is_empty() && self.task.len() <= 8192,
            "sharded goal requires kind sharded_exploration and a task of up to 8192 bytes"
        );
        ensure!(
            (1..=MAX_SHARDS).contains(&self.max_shards),
            "invalid shard ceiling (1..={MAX_SHARDS})"
        );
        ensure!(
            (1..=MAX_SHARD_BYTES).contains(&self.max_bytes_per_shard),
            "invalid shard byte budget"
        );
        ensure!(
            (1..=MAX_SHARD_LINES).contains(&self.max_lines_per_shard),
            "invalid shard line budget"
        );
        ensure!(
            self.hard_tokens > 0,
            "sharded exploration requires a positive hard token ceiling"
        );
        ensure!(
            self.contains
                .as_ref()
                .is_none_or(|pattern| !pattern.is_empty() && pattern.len() <= 256),
            "literal content filter must contain 1 to 256 bytes"
        );
        ensure!(
            self.symbol
                .as_ref()
                .is_none_or(|symbol| !symbol.is_empty() && symbol.len() <= 256),
            "symbol filter must contain 1 to 256 bytes"
        );
        ensure!(
            self.paths.len() <= 32
                && self.paths.iter().all(|path| path.len() <= 256
                    && !path.contains('\\')
                    && path
                        .split('/')
                        .all(|segment| !matches!(segment, "" | "." | ".."))),
            "shard path filters must be bounded repository-relative globs"
        );
        if self.peer_advisory_sharing {
            ensure!(
                self.role == ExplorationRole::Researcher,
                "opt-in sharded peer-advisory sharing is supported only for researcher shards"
            );
            if let Some(limits) = &self.peer_advisory_limits {
                limits.validate().map_err(|error| {
                    anyhow::anyhow!("invalid sharded peer_advisory_limits: {error}")
                })?;
            }
        } else {
            ensure!(
                self.peer_advisory_limits.is_none(),
                "peer_advisory_limits requires peer_advisory_sharing to be enabled"
            );
        }
        Ok(())
    }
}

fn commit_oid(repo: &Repository, value: &str) -> Result<Oid> {
    let oid = Oid::from_str(value)?;
    ensure!(
        oid.to_string() == value,
        "snapshot must be a full canonical Git commit OID"
    );
    repo.find_commit(oid)?;
    Ok(oid)
}

pub(crate) fn enumerate(repo: &Path, mut goal: ShardedGoal) -> Result<ShardManifest> {
    goal.validate()?;
    let repo = crate::git_repository::discover(repo)?;
    let snapshot = match &goal.snapshot_oid {
        Some(value) => commit_oid(&repo, value)?,
        None => repo.head()?.peel_to_commit()?.id(),
    };
    goal.snapshot_oid = Some(snapshot.to_string());
    let tree = repo.find_commit(snapshot)?.tree()?;
    let older = goal
        .changed_since_oid
        .as_ref()
        .map(|oid| -> Result<_> { Ok(repo.find_commit(commit_oid(&repo, oid)?)?.tree()?) })
        .transpose()?;
    let (mut targets, sources) = {
        let mut inventory = Inventory {
            odb: repo.odb()?,
            goal: &goal,
            older,
            entries: 0,
            bytes: 0,
            targets: BTreeMap::new(),
            sources: BTreeMap::new(),
        };
        inventory.visit(&repo, &tree, b"", 0)?;
        (inventory.targets, inventory.sources)
    };
    let semantic = (goal.strategy == ShardStrategy::Semantic || goal.symbol.is_some())
        .then(|| crate::repo_semantic::scan_snapshot_sources(&sources));
    if let Some(symbol) = &goal.symbol {
        let map = semantic
            .as_ref()
            .context("symbol filter requires snapshot semantics")?;
        ensure!(
            map.errors.is_empty(),
            "symbol query could not fully parse the selected semantic sources"
        );
        let mut matches = BTreeMap::<_, Vec<_>>::new();
        for entry in &map.symbols {
            if entry.name == *symbol || entry.qualified_path.join("::") == *symbol {
                let ids = matches.entry(&entry.file).or_default();
                ensure!(
                    ids.len() < MAX_SYMBOLS_PER_SHARD && entry.id.len() <= 4096,
                    "symbol filter exceeds the per-file symbol evidence budget"
                );
                ids.push(entry.id.clone());
            }
        }
        targets.retain(|path, target| {
            let Some(mut ids) = matches.remove(path) else {
                return false;
            };
            ids.sort();
            ids.dedup();
            target.symbol_ids = ids;
            true
        });
    }
    ensure!(
        !targets.is_empty(),
        "sharded exploration selected no regular tracked files"
    );
    let (strategy_used, ordered) = match &semantic {
        Some(map) if goal.strategy == ShardStrategy::Semantic => semantic_order(&targets, map),
        _ => (ShardStrategy::Locality, targets.keys().cloned().collect()),
    };
    let shards = partition(
        &goal,
        snapshot,
        ordered.into_iter().filter_map(|path| targets.remove(&path)),
    )?;
    ensure!(
        targets.is_empty(),
        "shard ordering did not cover the complete target inventory"
    );
    ensure!(goal.hard_tokens >= token_reservation(shards.len()),
        "sharded exploration budget cannot reserve initial shard and review dispatches (need {} tokens)", token_reservation(shards.len()));

    let mut manifest = ShardManifest {
        version: 1,
        snapshot_oid: snapshot.to_string(),
        strategy_used,
        shard_count: shards.len(),
        shards,
        goal,
        sha256: String::new(),
    };
    manifest.sha256 = manifest.digest()?;
    Ok(manifest)
}

impl ShardManifest {
    fn digest(&self) -> Result<String> {
        Ok(sha256_hex(&serde_json::to_vec(&(
            self.version,
            &self.snapshot_oid,
            self.strategy_used,
            self.shard_count,
            &self.shards,
            &self.goal,
        ))?))
    }

    pub(crate) fn validate_digest(&self) -> Result<()> {
        self.goal.validate()?;
        ensure!(
            self.version == 1
                && self.shard_count == self.shards.len()
                && (1..=self.goal.max_shards).contains(&self.shard_count)
                && self.goal.snapshot_oid.as_deref() == Some(self.snapshot_oid.as_str())
                && self.goal.hard_tokens >= token_reservation(self.shard_count)
                && self.sha256 == self.digest()?,
            "invalid shard manifest or digest mismatch"
        );
        let mut paths = BTreeSet::new();
        for shard in &self.shards {
            ensure!(
                (1..=MAX_FILES_PER_SHARD).contains(&shard.targets.len())
                    && shard
                        .targets
                        .windows(2)
                        .all(|pair| pair[0].path < pair[1].path)
                    && shard
                        .targets
                        .iter()
                        .all(|target| paths.insert(&target.path))
                    && shard.id == shard_id(&self.snapshot_oid, &shard.targets)?,
                "shard manifest has invalid target membership or shard identities"
            );
        }
        Ok(())
    }

    pub(crate) fn verify(&self, repo: &Path) -> Result<()> {
        self.validate_digest()?;
        // A recomputed checksum alone cannot authorize an edited target list.
        // Rebuild from Git objects to reject omitted, substituted, or reordered targets.
        ensure!(
            *self == enumerate(repo, self.goal.clone())?,
            "shard manifest differs from pinned Git enumeration"
        );
        Ok(())
    }
}

struct Inventory<'repo> {
    odb: git2::Odb<'repo>,
    goal: &'repo ShardedGoal,
    older: Option<Tree<'repo>>,
    entries: usize,
    bytes: u64,
    targets: BTreeMap<PathBuf, ShardTarget>,
    sources: BTreeMap<PathBuf, String>,
}

impl Inventory<'_> {
    fn visit(
        &mut self,
        repo: &Repository,
        tree: &Tree<'_>,
        prefix: &[u8],
        depth: usize,
    ) -> Result<()> {
        ensure!(depth <= 128, "Git snapshot exceeds shard enumeration depth");
        for entry in tree {
            self.entries += 1;
            ensure!(
                self.entries <= MAX_TREE_ENTRIES,
                "Git snapshot exceeds shard enumeration entry limit"
            );
            let mut raw_path = [prefix, entry.name_bytes()].concat();
            let filter_path = String::from_utf8_lossy(&raw_path);
            // Git tree paths use only '/' as a separator, even on Windows.
            if !filter_path.contains('\\')
                && crate::repo_map::is_ignored_scan_path(Path::new(filter_path.as_ref()))
            {
                continue;
            }
            if entry.kind() == Some(ObjectType::Tree) {
                raw_path.push(b'/');
                self.visit(repo, &repo.find_tree(entry.id())?, &raw_path, depth + 1)?;
            } else if matches!(entry.filemode(), 0o100644 | 0o100755)
                && (self.goal.paths.is_empty()
                    || self
                        .goal
                        .paths
                        .iter()
                        .any(|pattern| path_matches(pattern, &filter_path)))
            {
                let text = std::str::from_utf8(&raw_path)
                    .context("Git snapshot contains a non-UTF-8 path")?;
                let path = Path::new(text);
                ensure!(
                    text.split('/')
                        .all(|name| !matches!(name, "" | "." | "..") && name.len() <= 255)
                        && !text.contains(['\\', ':'])
                        && !text.chars().any(char::is_control)
                        && normalize_repo_relative_path(path)? == path,
                    "unsupported Git snapshot path {}",
                    path.display()
                );
                if self.changed_since(path, &entry)? {
                    self.add(repo, path.to_path_buf(), entry.id())?;
                }
            }
        }
        Ok(())
    }

    fn changed_since(&self, path: &Path, entry: &git2::TreeEntry<'_>) -> Result<bool> {
        if let Some(older) = &self.older {
            match older.get_path(path) {
                Ok(old) if old.id() == entry.id() && old.filemode() == entry.filemode() => {
                    return Ok(false)
                }
                Ok(_) => {}
                Err(error) if error.code() == git2::ErrorCode::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    fn add(&mut self, repo: &Repository, path: PathBuf, oid: Oid) -> Result<()> {
        let (bytes, kind) = self.odb.read_header(oid)?;
        let bytes = u64::try_from(bytes)?;
        ensure!(
            kind == ObjectType::Blob && bytes <= MAX_TOTAL_BYTES.saturating_sub(self.bytes),
            "Git snapshot exceeds aggregate shard scan byte budget"
        );
        self.bytes += bytes;
        if self.goal.contains.is_none() && self.goal.symbol.is_none() {
            ensure!(
                bytes <= self.goal.max_bytes_per_shard,
                "target {} exceeds shard byte budget",
                path.display()
            );
        }
        let blob = repo.find_blob(oid)?;
        let contents = blob.content();
        if let Some(pattern) = &self.goal.contains {
            if !contents
                .windows(pattern.len())
                .any(|window| window == pattern.as_bytes())
            {
                return Ok(());
            }
        }
        let lines = crate::repo_map::physical_line_count(contents)?;
        if self.goal.symbol.is_none() {
            ensure!(
                self.targets.len() < self.goal.max_shards * MAX_FILES_PER_SHARD,
                "shard ceiling cannot accommodate the selected file count"
            );
            ensure!(
                lines <= self.goal.max_lines_per_shard,
                "target {} exceeds shard line budget",
                path.display()
            );
        }
        if (self.goal.strategy == ShardStrategy::Semantic || self.goal.symbol.is_some())
            && crate::repo_semantic::supports_snapshot_source(&path)
        {
            match std::str::from_utf8(contents) {
                Ok(source) => {
                    self.sources.insert(path.clone(), source.to_owned());
                }
                Err(error) if self.goal.symbol.is_some() => {
                    return Err(error).context("symbol query requires UTF-8 source")
                }
                Err(_) => {}
            }
        }
        self.targets.insert(
            path.clone(),
            ShardTarget {
                path,
                blob_oid: oid.to_string(),
                bytes,
                lines,
                symbol_ids: Vec::new(),
            },
        );
        Ok(())
    }
}

fn path_matches(glob: &str, path: &str) -> bool {
    let path = path.split('/').collect::<Vec<_>>();
    let mut matches = vec![false; path.len() + 1];
    matches[0] = true;
    for segment in glob.split('/') {
        if segment == "**" {
            for index in 1..matches.len() {
                matches[index] |= matches[index - 1];
            }
        } else {
            for index in (1..matches.len()).rev() {
                matches[index] = matches[index - 1] && segment_matches(segment, path[index - 1]);
            }
            matches[0] = false;
        }
    }
    matches[path.len()]
}

fn segment_matches(glob: &str, text: &str) -> bool {
    let text = text.chars().collect::<Vec<_>>();
    let mut matches = vec![false; text.len() + 1];
    matches[0] = true;
    for char in glob.chars() {
        if char == '*' {
            for index in 1..matches.len() {
                matches[index] |= matches[index - 1];
            }
        } else {
            for index in (1..matches.len()).rev() {
                matches[index] = matches[index - 1] && (char == '?' || char == text[index - 1]);
            }
            matches[0] = false;
        }
    }
    matches[text.len()]
}

fn semantic_order(
    targets: &BTreeMap<PathBuf, ShardTarget>,
    map: &crate::repo_semantic::SemanticRepoMap,
) -> (ShardStrategy, Vec<PathBuf>) {
    let failed = map
        .errors
        .iter()
        .map(|error| &error.file)
        .collect::<BTreeSet<_>>();
    let mut neighbors: BTreeMap<&PathBuf, BTreeSet<&PathBuf>> = BTreeMap::new();
    for edge in &map.dependencies {
        if let Some(to) = &edge.to_file {
            let from = &edge.from_file;
            if from != to
                && !failed.contains(from)
                && !failed.contains(to)
                && targets.contains_key(to)
                && targets.contains_key(from)
            {
                neighbors.entry(from).or_default().insert(to);
                neighbors.entry(to).or_default().insert(from);
            }
        }
    }
    if neighbors.is_empty() {
        return (ShardStrategy::Locality, targets.keys().cloned().collect());
    }
    let mut visited = BTreeSet::new();
    let mut order = Vec::with_capacity(targets.len());
    for root in neighbors.keys().copied().chain(targets.keys()) {
        if visited.insert(root) {
            let mut queue = std::collections::VecDeque::from([root]);
            while let Some(path) = queue.pop_front() {
                order.push(path.clone());
                for neighbor in neighbors.get(path).into_iter().flatten().copied() {
                    if visited.insert(neighbor) {
                        queue.push_back(neighbor);
                    }
                }
            }
        }
    }
    (ShardStrategy::Semantic, order)
}

fn partition(
    goal: &ShardedGoal,
    snapshot: Oid,
    targets: impl Iterator<Item = ShardTarget>,
) -> Result<Vec<ExplorationShard>> {
    let mut shards = Vec::new();
    let mut batch = Vec::new();
    let (mut bytes, mut lines, mut symbols, mut coordinates) = (0, 0, 0, 0);
    for target in targets {
        ensure!(
            target.bytes <= goal.max_bytes_per_shard && target.lines <= goal.max_lines_per_shard,
            "target {} exceeds shard byte or line budget",
            target.path.display()
        );

        let coordinate_bytes = target.path.as_os_str().len()
            + target.symbol_ids.iter().map(String::len).sum::<usize>();
        ensure!(
            coordinate_bytes <= MAX_COORDINATE_BYTES_PER_SHARD,
            "target {} exceeds shard coordinate budget",
            target.path.display()
        );
        if batch.len() == MAX_FILES_PER_SHARD
            || bytes + target.bytes > goal.max_bytes_per_shard
            || lines + target.lines > goal.max_lines_per_shard
            || symbols + target.symbol_ids.len() > MAX_SYMBOLS_PER_SHARD
            || coordinates + coordinate_bytes > MAX_COORDINATE_BYTES_PER_SHARD
        {
            push_shard(goal, snapshot, &mut shards, std::mem::take(&mut batch))?;
            (bytes, lines, symbols, coordinates) = (0, 0, 0, 0);
        }
        bytes += target.bytes;
        lines += target.lines;
        symbols += target.symbol_ids.len();
        coordinates += coordinate_bytes;
        batch.push(target);
    }
    if !batch.is_empty() {
        push_shard(goal, snapshot, &mut shards, batch)?;
    }
    Ok(shards)
}

fn push_shard(
    goal: &ShardedGoal,
    snapshot: Oid,
    shards: &mut Vec<ExplorationShard>,
    mut targets: Vec<ShardTarget>,
) -> Result<()> {
    if shards.len() >= goal.max_shards {
        bail!(
            "shard ceiling {} exceeded; review the preview scope or increase the ceiling",
            goal.max_shards
        );
    }
    targets.sort_by(|left, right| left.path.cmp(&right.path));
    let id = shard_id(&snapshot.to_string(), &targets)?;
    shards.push(ExplorationShard { id, targets });
    Ok(())
}

fn shard_id(snapshot: &str, targets: &[ShardTarget]) -> Result<String> {
    let digest = sha256_hex(&serde_json::to_vec(&(snapshot, targets))?);
    Ok(format!("{ASSIGNMENT_PREFIX}{}", &digest[..24]))
}

pub(crate) const TOKENS_PER_DISPATCH: usize = 16_384;
pub(crate) const REVIEW_LENS_COUNT: usize = 3;

pub(crate) fn token_reservation(shard_count: usize) -> usize {
    shard_count
        .saturating_mul(1 + REVIEW_LENS_COUNT)
        .saturating_mul(TOKENS_PER_DISPATCH)
}

pub(crate) fn preview(repo: &Path, text: &str) -> Result<ShardManifest> {
    enumerate(
        repo,
        parse_goal(text)?.context("shard preview requires a sharded_exploration goal")?,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture(files: &[(&str, &str)]) -> Result<(tempfile::TempDir, String)> {
        let dir = tempfile::tempdir()?;
        let repo = Repository::init(dir.path())?;
        let mut index = repo.index()?;
        for (path, source) in files {
            let file = dir.path().join(path);
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(file, source)?;
            index.add_path(Path::new(path))?;
        }
        index.write()?;
        let tree = repo.find_tree(index.write_tree()?)?;
        let signature =
            git2::Signature::new("Fixture", "fixture@example.test", &git2::Time::new(100, 0))?;
        let commit = repo.commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])?;
        Ok((dir, commit.to_string()))
    }

    fn goal(overrides: serde_json::Value) -> Result<ShardedGoal> {
        let mut value = serde_json::json!({"kind":GOAL_KIND, "task":"Collect file locations"});
        let fields = overrides.as_object().context("fixture goal overrides")?;
        value
            .as_object_mut()
            .context("fixture goal")?
            .extend(fields.clone());
        Ok(serde_json::from_value(value)?)
    }

    #[test]
    fn sharded_snapshot_is_deterministic_and_ignores_dirty_and_untracked_files() -> Result<()> {
        let (repo, commit) = fixture(&[
            ("one/a.txt", "marker\nold\n"),
            ("one/b.txt", "different"),
            ("two/a.txt", "marker"),
        ])?;
        let request = goal(serde_json::json!({"paths":["one/**/*.txt"], "contains":"marker"}))?;
        let original = enumerate(repo.path(), request.clone())?;
        std::fs::write(repo.path().join("one/a.txt"), "changed")?;
        std::fs::write(repo.path().join("one/new.txt"), "marker")?;
        assert_eq!(original, enumerate(repo.path(), request)?);
        assert_eq!(original.snapshot_oid, commit);
        assert_eq!(original.strategy_used, ShardStrategy::Locality);
        assert_eq!(original.shards[0].paths(), [PathBuf::from("one/a.txt")]);
        assert_eq!(original.shards[0].targets[0].lines, 2);
        original.verify(repo.path())?;
        Ok(())
    }

    #[test]
    fn path_filter_excludes_unrelated_unsupported_git_names() -> Result<()> {
        let (dir, commit) = fixture(&[("selected/a.txt", "a")])?;
        let repo = Repository::open(dir.path())?;
        let parent = repo.find_commit(Oid::from_str(&commit)?)?;
        let tree = parent.tree()?;
        let mut root = repo.treebuilder(Some(&tree))?;
        let blob = repo.blob(b"excluded")?;
        let names = [b"bad:name.txt".as_slice(), b"bad\\name.txt", b"bad\xff.txt"];
        let odb = repo.odb()?;
        for (index, name) in names.iter().enumerate() {
            // Build the Git object directly so host filesystem rules cannot
            // prevent the test from representing names in an imported tree.
            let entry = [b"100644 ".as_slice(), *name, b"\0", blob.as_bytes()].concat();
            let subtree = odb.write(ObjectType::Tree, &entry)?;
            root.insert(format!("excluded-{index}"), subtree, 0o040000)?;
        }
        let tree = repo.find_tree(root.write()?)?;
        let signature = parent.author();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "with exclusions",
            &tree,
            &[&parent],
        )?;

        let selected = enumerate(
            dir.path(),
            goal(serde_json::json!({"paths":["selected/**"]}))?,
        )?;
        assert_eq!(
            selected.shards[0].paths(),
            [PathBuf::from("selected/a.txt")]
        );
        for index in 0..names.len() {
            let pattern = format!("excluded-{index}/bad*.txt");
            let request = goal(serde_json::json!({"paths":[pattern]}))?;
            assert!(enumerate(dir.path(), request).is_err(), "{pattern}");
        }
        Ok(())
    }

    #[test]
    fn sharded_diff_filter_compares_pinned_trees() -> Result<()> {
        let (dir, old) = fixture(&[("keep.txt", "same"), ("change.txt", "old")])?;
        let repo = Repository::open(dir.path())?;
        let parent = repo.find_commit(Oid::from_str(&old)?)?;
        let mut index = repo.index()?;
        for (path, contents) in [("change.txt", "new"), ("added.txt", "added")] {
            std::fs::write(dir.path().join(path), contents)?;
            index.add_path(Path::new(path))?;
        }
        let tree = repo.find_tree(index.write_tree()?)?;
        let signature = parent.author();
        let new = repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "updated fixture",
            &tree,
            &[&parent],
        )?;
        let manifest = enumerate(
            dir.path(),
            goal(serde_json::json!({
                "snapshot_oid": new.to_string(), "changed_since_oid": old,
            }))?,
        )?;
        assert_eq!(
            manifest.shards[0].paths(),
            [PathBuf::from("added.txt"), PathBuf::from("change.txt")]
        );
        assert_eq!(manifest.snapshot_oid, new.to_string());
        let earlier = enumerate(dir.path(), goal(serde_json::json!({"snapshot_oid": old}))?)?;
        assert_eq!(
            earlier.shards[0].paths(),
            [PathBuf::from("change.txt"), PathBuf::from("keep.txt")]
        );
        Ok(())
    }

    #[test]
    fn sharded_semantics_keeps_connected_files_together() -> Result<()> {
        let (repo, _) = fixture(&[
            ("src/lib.rs", "mod z;\n"),
            ("src/m.rs", "fn unrelated() {}\n"),
            ("src/z.rs", "fn helper() {}\n"),
        ])?;
        let locality = enumerate(
            repo.path(),
            goal(serde_json::json!({"strategy":"locality", "max_lines_per_shard":2}))?,
        )?;
        let semantic = enumerate(
            repo.path(),
            goal(serde_json::json!({"strategy":"semantic", "max_lines_per_shard":2}))?,
        )?;
        assert_eq!(
            locality.shards[0].paths(),
            [PathBuf::from("src/lib.rs"), PathBuf::from("src/m.rs")]
        );
        assert_eq!(semantic.strategy_used, ShardStrategy::Semantic);
        assert_eq!(
            semantic.shards[0].paths(),
            [PathBuf::from("src/lib.rs"), PathBuf::from("src/z.rs")]
        );
        Ok(())
    }

    #[test]
    fn sharded_symbol_query_binds_exact_symbols_in_the_commit() -> Result<()> {
        let (repo, _) = fixture(&[
            ("src/lib.rs", "pub fn endpoint() {}"),
            ("src/m.rs", "pub fn unrelated() {}"),
            ("src/z.txt", "endpoint"),
        ])?;
        let manifest = enumerate(repo.path(), goal(serde_json::json!({"symbol":"endpoint"}))?)?;
        let [shard] = manifest.shards.as_slice() else {
            bail!("expected one shard")
        };
        let symbols = shard.symbols();
        let [symbol] = symbols.as_slice() else {
            bail!("expected one symbol")
        };
        assert!(symbol.ends_with("::endpoint"), "{symbol}");
        assert_eq!(shard.paths(), [PathBuf::from("src/lib.rs")]);
        manifest.verify(repo.path())?;
        Ok(())
    }

    #[test]
    fn sharded_manifest_refuses_limits_and_rehashed_coverage_tampering() -> Result<()> {
        let (repo, _) = fixture(&[("a.txt", "one\n"), ("b.txt", "two\n")])?;
        for (limits, message) in [
            (
                serde_json::json!({"max_shards":1, "max_lines_per_shard":1}),
                "shard ceiling",
            ),
            (serde_json::json!({"max_bytes_per_shard":1}), "shard byte"),
            (
                serde_json::json!({"hard_tokens":1}),
                "budget cannot reserve",
            ),
        ] {
            let error = enumerate(repo.path(), goal(limits)?).expect_err("must fail closed");
            assert!(error.to_string().contains(message), "{error:#}");
        }
        let mut manifest = enumerate(repo.path(), goal(serde_json::json!({}))?)?;
        manifest.shards[0].targets.pop();
        assert!(manifest.verify(repo.path()).is_err());
        manifest.shards[0].id = shard_id(&manifest.snapshot_oid, &manifest.shards[0].targets)?;
        manifest.sha256 = manifest.digest()?;
        manifest.validate_digest()?;
        assert!(manifest.verify(repo.path()).is_err());
        Ok(())
    }
}
