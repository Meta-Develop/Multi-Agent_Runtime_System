//! Check commands that the owner approved for a repository. The parent runs them
//! on every Execution candidate before review, whatever the Worker reported.
//!
//! The command list comes only from an owner-private file outside the repository.
//! Nothing in the working tree or in Git metadata can add, change or remove a
//! check. The file, its commands and their executables are pinned when the run
//! binds them and verified again around each candidate, so a change during the
//! run fails closed.
use super::*;
use crate::{
    artifacts::{
        repository_authenticator_key_only,
        state_auth::{AuthenticationDomain, AuthenticationTag},
    },
    merge::held_out::{CargoDependencies, CommandObservation, CommandObservationStatus},
    safe_state::BoundedRegularReader,
};
use anyhow::ensure;
use std::{cell::RefCell, ffi::OsString, marker::PhantomData, rc::Rc, sync::Arc, time::Instant};

const CONFIG_ENVIRONMENT: &str = "MARS_OWNER_CHECKS_CONFIG";
const DEFAULT_CONFIG: &str = "mars/owner-checks.json";
const POLICY_VERSION: u32 = 1;
const RECEIPT_VERSION: u32 = 1;
const BINDING_ARTIFACT: &str = "owner-checks/binding.json";
const MAX_BINDING_BYTES: usize = 1024 * 1024;
const BINDING_TAG_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0owner-checks-binding\0v1\0");
#[cfg(unix)]
const MAX_POLICY_BYTES: u64 = 65_536;
#[cfg(unix)]
const MAX_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COMMANDS: usize = 8;
const MAX_ID_CHARS: usize = 128;
const MAX_ARGS: usize = 32;
const MAX_ARGV_BYTES: usize = 4096;
/// Time for one command when the run has no duration limit.
const MAX_COMMAND_SECONDS: u64 = 600;
/// Programs that run another program named by their arguments or by `argv[0]`.
const WRAPPERS: [&str; 9] = [
    "env",
    "busybox",
    "toybox",
    "coreutils",
    "timeout",
    "nice",
    "xargs",
    "stdbuf",
    "setsid",
];

/// Shells and script interpreters with the only options that they may get before
/// the script file. Any other option is refused, because it could carry code.
struct Interpreter {
    names: &'static [&'static str],
    /// One-letter options without a value.
    flags: &'static str,
    /// One-letter options with a value, attached or in the next argument.
    valued: &'static str,
    /// The option that names an installed module instead of a script file.
    module: Option<char>,
    long: &'static [&'static str],
}

const INTERPRETERS: [Interpreter; 6] = [
    Interpreter {
        names: &[
            "sh", "bash", "zsh", "dash", "fish", "ksh", "ash", "csh", "tcsh", "mksh",
        ],
        // Syntax check, errexit, nounset and xtrace.
        flags: "neux",
        valued: "",
        module: None,
        long: &[],
    },
    Interpreter {
        // `-e` is an abbreviation of `-EncodedCommand` here.
        names: &["pwsh"],
        flags: "",
        valued: "",
        module: None,
        long: &[],
    },
    Interpreter {
        names: &["python"],
        flags: "bBEIOPqsSuv",
        valued: "WX",
        module: Some('m'),
        long: &[],
    },
    Interpreter {
        names: &["perl"],
        flags: "ctTwWX",
        valued: "I",
        module: None,
        long: &[],
    },
    Interpreter {
        names: &["ruby"],
        flags: "cw",
        valued: "I",
        module: None,
        long: &[],
    },
    Interpreter {
        names: &["node", "nodejs"],
        flags: "c",
        valued: "",
        module: None,
        long: &["--check", "--enable-source-maps", "--no-warnings", "--test"],
    },
];

impl Interpreter {
    /// Whether the arguments name a script file or module, without inline code.
    fn runs_a_script(&self, arguments: &[String]) -> bool {
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            if !argument.starts_with(['-', '+']) {
                return true;
            }
            if self.long.contains(&argument.as_str()) {
                continue;
            }
            let Some(options) = argument.strip_prefix('-').filter(|o| !o.is_empty()) else {
                return false;
            };
            for (index, option) in options.char_indices() {
                if self.flags.contains(option) {
                    continue;
                }
                let is_module = self.module == Some(option);
                if !is_module && !self.valued.contains(option) {
                    return false;
                }
                let attached = index + option.len_utf8() < options.len();
                if !attached && arguments.next().is_none() {
                    return false;
                }
                if is_module {
                    return true;
                }
                break;
            }
        }
        false
    }
}

/// Whether `name` is `program`, possibly with a version such as `python3.12`,
/// `ksh93` or `bash-5.2`.
fn is_program(name: &str, program: &str) -> bool {
    name.strip_prefix(program).is_some_and(|version| {
        version.is_empty()
            || version
                .strip_prefix('-')
                .unwrap_or(version)
                .starts_with(|first: char| first.is_ascii_digit())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApprovedCommand {
    id: String,
    argv: Vec<String>,
    #[serde(default)]
    require_libtest_result: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepositoryChecks {
    repo_root: PathBuf,
    commands: Vec<ApprovedCommand>,
    #[serde(default)]
    cargo_dependencies: Option<CargoDependencies>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    #[serde(default)]
    commands: Option<Vec<ApprovedCommand>>,
    #[serde(default)]
    cargo_dependencies: Option<CargoDependencies>,
    #[serde(default)]
    repositories: Option<Vec<RepositoryChecks>>,
}

type Checks = (Vec<ApprovedCommand>, Option<CargoDependencies>);

/// Where the policy path came from, which decides how much it may leave open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// `--owner-checks`: must cover this repository.
    Flag,
    /// `MARS_OWNER_CHECKS_CONFIG`: must exist, but may not list this repository.
    Environment,
    /// The per-user default file: must name each repository that it covers.
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Source {
    path: PathBuf,
    origin: Origin,
}

/// One approved command with its executable pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PinnedCommand {
    id: String,
    /// The approved argv with the symlink-resolved executable.
    argv: Vec<String>,
    require_libtest_result: bool,
    executable_sha256: String,
    command_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    policy_sha256: String,
    commands: Vec<PinnedCommand>,
    cargo_dependencies: Option<CargoDependencies>,
}

#[derive(Debug)]
pub(crate) struct BoundOwnerChecks {
    repo: PathBuf,
    source: Source,
    identity: Identity,
}

thread_local! {
    static BOUND: RefCell<Option<Arc<BoundOwnerChecks>>> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Runs once between the last check and the final comparison.
    pub(super) static BEFORE_REVALIDATION: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
}

/// Keeps the owner checks bound to the launching thread for one run.
pub(crate) struct OwnerChecksGuard {
    previous: Option<Arc<BoundOwnerChecks>>,
    _thread_affine: PhantomData<Rc<()>>,
}

impl Drop for OwnerChecksGuard {
    fn drop(&mut self) {
        BOUND.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Copy the binding of the scheduling thread into an assignment thread.
pub(crate) fn install_captured(binding: Option<Arc<BoundOwnerChecks>>) -> OwnerChecksGuard {
    BOUND.with(|slot| OwnerChecksGuard {
        previous: std::mem::replace(&mut *slot.borrow_mut(), binding),
        _thread_affine: PhantomData,
    })
}

pub(crate) fn captured_binding() -> Option<Arc<BoundOwnerChecks>> {
    BOUND.with(|slot| slot.borrow().clone())
}

/// Bind the owner checks of `repo` for a run. `None` means that the owner
/// configured none for it. An unusable configuration is an error.
pub(crate) fn bind(repo: &Path, flag: Option<&Path>) -> Result<Option<OwnerChecksGuard>> {
    bind_with_environment(repo, flag, &|name| std::env::var_os(name))
}

fn bind_with_environment(
    repo: &Path,
    flag: Option<&Path>,
    environment: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<OwnerChecksGuard>> {
    let Some(source) = find_source(flag, environment)? else {
        return Ok(None);
    };
    let repo = fs::canonicalize(discover_repo_root(repo)?)?;
    let identity = resolve(&repo, &source)
        .with_context(|| format!("owner checks {} cannot be used", source.path.display()))?;
    Ok(identity.map(|identity| {
        install_captured(Some(Arc::new(BoundOwnerChecks {
            repo,
            source,
            identity,
        })))
    }))
}

fn find_source(
    flag: Option<&Path>,
    environment: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<Source>> {
    if let Some(path) = flag {
        return Ok(Some(Source {
            path: path.to_path_buf(),
            origin: Origin::Flag,
        }));
    }
    if let Some(path) = environment(CONFIG_ENVIRONMENT) {
        return Ok(Some(Source {
            path: PathBuf::from(path),
            origin: Origin::Environment,
        }));
    }
    let directories = [
        environment("XDG_CONFIG_HOME").map(PathBuf::from),
        environment("HOME").map(|home| Path::new(&home).join(".config")),
    ];
    // The XDG specification ignores relative directories.
    for directory in directories
        .into_iter()
        .flatten()
        .filter(|d| d.is_absolute())
    {
        // The user directory may be linked. The files below it may not be.
        let directory = match fs::canonicalize(&directory) {
            Ok(directory) => directory,
            Err(error) if is_absent(&error) => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect configuration in {}", directory.display())
                })
            }
        };
        let path = directory.join(DEFAULT_CONFIG);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Ok(Some(Source {
                    path,
                    origin: Origin::Default,
                }))
            }
            Err(error) if is_absent(&error) => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect owner checks {}", path.display()))
            }
        }
    }
    Ok(None)
}

/// Refuse a command that would cross the macOS VM bridge without its owner checks.
/// The bridge sends only the arguments, so the environment and the files of the
/// host never reach [`bind`] in the guest. `arguments` are the normalized ones.
pub(crate) fn require_bridgeable_source(
    arguments: &[OsString],
    environment: &dyn Fn(&str) -> Option<OsString>,
) -> Result<()> {
    use clap::CommandFactory;
    let native = environment("MARS_MACOS_NO_VM_BRIDGE")
        .is_some_and(|value| ["1", "true", "yes"].iter().any(|yes| value == *yes));
    if native || !crate::macos_vm_bridge::should_bridge_args(arguments) {
        return Ok(());
    }
    // The bridge adds required options later, so an incomplete command is normal.
    // Arguments that do not parse at all are refused by the guest.
    let matches = match crate::cli::Cli::command()
        .ignore_errors(true)
        .try_get_matches_from(arguments)
    {
        Ok(matches) => matches,
        // `ignore_errors` does not suppress help/version output (`mars inbox help`
        // and friends), so those still arrive as errors here. A help or parse error
        // never starts a run, so let the CLI path report it normally.
        Err(_) => return Ok(()),
    };
    let Some((name, command)) = matches.subcommand() else {
        return Ok(());
    };
    let binds_checks = match name {
        "run" | "re-audit" => true,
        "resume" => matches!(
            command.try_get_one::<bool>("continue_approved"),
            Ok(Some(true))
        ),
        _ => false,
    };
    if !binds_checks || command.contains_id("owner_checks") {
        return Ok(());
    }
    if let Some(source) = find_source(None, environment)? {
        let origin = match source.origin {
            Origin::Environment => CONFIG_ENVIRONMENT,
            _ => "the default owner checks file",
        };
        bail!(
            "{origin} ({}) is configured on this macOS host, but it does not cross the macOS VM \
             bridge, so the owner checks would not run; pass --owner-checks <FILE> with a path \
             that exists in the Linux guest, or unset {CONFIG_ENVIRONMENT} and remove the default \
             file if no owner checks are intended",
            source.path.display()
        );
    }
    Ok(())
}

/// A user directory such as `/dev/null` holds no configuration either.
fn is_absent(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(error.kind(), NotFound | NotADirectory)
}

/// Every directory whose content belongs to the repository: this worktree, the
/// Git directory, the main worktree and the other linked worktrees.
fn repository_roots(repo: &Path) -> Result<Vec<PathBuf>> {
    let repository = crate::git_repository::open(repo)?;
    let common = fs::canonicalize(repository.commondir())?;
    let mut roots = vec![repo.to_path_buf()];
    if common.file_name() == Some(OsStr::new(".git")) {
        roots.extend(common.parent().map(Path::to_path_buf));
    }
    roots.push(common);
    for name in repository.worktrees()?.iter().flatten() {
        // A pruned worktree has no directory left to protect.
        if let Ok(worktree) = repository.find_worktree(name) {
            roots.extend(fs::canonicalize(worktree.path()));
        }
    }
    Ok(roots)
}

fn is_plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|part| {
            matches!(
                part,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
}

fn digest(bytes: &[u8]) -> String {
    crate::artifacts::state_auth::sha256_hex(bytes)
}

/// Read, validate and pin the checks for `repo`. `None` means that the file is
/// valid but has no entry for this repository.
#[cfg(not(unix))]
fn resolve(_repo: &Path, _source: &Source) -> Result<Option<Identity>> {
    bail!("owner checks need Unix file ownership and permissions")
}

#[cfg(unix)]
fn resolve(repo: &Path, source: &Source) -> Result<Option<Identity>> {
    use std::os::unix::fs::MetadataExt;
    let path = &source.path;
    ensure!(
        is_plain_absolute(path),
        "the file must have an absolute canonical path"
    );
    let roots = repository_roots(repo)?;
    let resolved = fs::canonicalize(path).context("the file is not readable")?;
    ensure!(
        !roots
            .iter()
            .any(|root| path.starts_with(root) || resolved.starts_with(root)),
        "the file must be outside the repository"
    );
    ensure!(
        resolved == *path,
        "the file must have a canonical path without symbolic links"
    );
    let private = |metadata: &fs::Metadata| -> Result<()> {
        ensure!(
            // SAFETY: `geteuid` has no preconditions and cannot fail.
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0,
            "the file and its directory must be private to the owner (modes 0600 and 0700)"
        );
        Ok(())
    };
    let parent = fs::symlink_metadata(path.parent().context("the file has no directory")?)?;
    ensure!(parent.is_dir(), "the file must be in a real directory");
    private(&parent)?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow_validated(path, MAX_POLICY_BYTES, private)?;
    let policy: Policy = serde_json::from_slice(&bytes).context("the file is not valid")?;
    let Some((commands, cargo_dependencies)) = select(policy, repo, source.origin)? else {
        return Ok(None);
    };
    let untrusted = untrusted_executable_roots(roots, std::env::var_os("HOME"));
    Ok(Some(Identity {
        policy_sha256: digest(&bytes),
        commands: commands
            .iter()
            .map(|command| {
                pin(repo, &untrusted, command, cargo_dependencies.as_ref())
                    .with_context(|| format!("owner check '{}' is refused", command.id))
            })
            .collect::<Result<_>>()?,
        cargo_dependencies,
    }))
}

/// Validate the whole policy and return the checks for `repo`.
fn select(policy: Policy, repo: &Path, origin: Origin) -> Result<Option<Checks>> {
    ensure!(
        policy.version == POLICY_VERSION,
        "unsupported owner checks version {}",
        policy.version
    );
    let repositories = match (policy.commands, policy.repositories) {
        (Some(commands), None) => {
            ensure!(
                origin != Origin::Default,
                "the default file must list its commands under repositories"
            );
            validate_commands(&commands)?;
            return Ok(Some((commands, policy.cargo_dependencies)));
        }
        (None, Some(repositories)) => repositories,
        _ => bail!("the file needs either commands or repositories"),
    };
    ensure!(
        policy.cargo_dependencies.is_none(),
        "cargo_dependencies belongs to a repository entry"
    );
    let mut seen = BTreeSet::new();
    let mut found = None;
    for entry in repositories {
        let root = entry.repo_root;
        ensure!(
            is_plain_absolute(&root)
                && fs::canonicalize(&root).map_or(true, |resolved| resolved == root),
            "repo_root {} must be an absolute canonical path",
            root.display()
        );
        ensure!(
            seen.insert(root.clone()),
            "repo_root {} is listed twice",
            root.display()
        );
        validate_commands(&entry.commands)
            .with_context(|| format!("the entry for {} is not valid", root.display()))?;
        if root == repo {
            found = Some((entry.commands, entry.cargo_dependencies));
        }
    }
    ensure!(
        found.is_some() || origin != Origin::Flag,
        "the file has no entry for {}",
        repo.display()
    );
    Ok(found)
}

fn validate_commands(commands: &[ApprovedCommand]) -> Result<()> {
    ensure!(
        (1..=MAX_COMMANDS).contains(&commands.len()),
        "a repository needs 1 to {MAX_COMMANDS} commands"
    );
    let mut ids = BTreeSet::new();
    for command in commands {
        ensure!(
            !command.id.is_empty()
                && command.id.len() <= MAX_ID_CHARS
                && command
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
            "a command id must have 1 to {MAX_ID_CHARS} characters from [A-Za-z0-9._-]"
        );
        ensure!(
            ids.insert(&command.id),
            "command id '{}' is used twice",
            command.id
        );
        validate_argv(&command.argv)
            .with_context(|| format!("owner check '{}' is refused", command.id))?;
    }
    Ok(())
}

fn validate_argv(argv: &[String]) -> Result<()> {
    ensure!(
        argv.len() <= MAX_ARGS
            && argv.iter().map(String::len).sum::<usize>() <= MAX_ARGV_BYTES
            && !argv.iter().any(|arg| arg.contains('\0')),
        "argv must have at most {MAX_ARGS} arguments and {MAX_ARGV_BYTES} bytes, without NUL"
    );
    let program = Path::new(argv.first().context("argv is empty")?);
    ensure!(
        program.is_absolute(),
        "argv[0] must be the absolute path of an executable"
    );
    refuse_wrapper(program, argv)
}

/// A check is one direct program. A shell or script interpreter may run a script
/// file, but it may not take code from its arguments or from standard input.
fn refuse_wrapper(program: &Path, argv: &[String]) -> Result<()> {
    let name = program
        .file_name()
        .and_then(OsStr::to_str)
        .context("argv[0] has no UTF-8 file name")?;
    ensure!(
        !WRAPPERS.iter().any(|wrapper| is_program(name, wrapper)),
        "'{name}' runs another program; name that program directly"
    );
    let interpreter = INTERPRETERS.iter().find(|interpreter| {
        interpreter
            .names
            .iter()
            .any(|program| is_program(name, program))
    });
    if let Some(interpreter) = interpreter {
        ensure!(
            interpreter.runs_a_script(&argv[1..]),
            "'{name}' may only run a script file with plain options, without -c or other inline \
             code"
        );
    }
    Ok(())
}

/// Directories where an agent or an unprivileged installer can place a program.
#[cfg(unix)]
fn untrusted_executable_roots(repository: Vec<PathBuf>, home: Option<OsString>) -> Vec<PathBuf> {
    let home = home.filter(|home| !home.is_empty()).map(PathBuf::from);
    let resolved_home = home.as_ref().and_then(|home| fs::canonicalize(home).ok());
    repository
        .into_iter()
        .chain(["/home", "/root"].map(PathBuf::from))
        .chain(home)
        .chain(resolved_home)
        .collect()
}

/// Resolve and hash the executable, so that a later change is visible.
#[cfg(unix)]
fn pin(
    repo: &Path,
    untrusted_roots: &[PathBuf],
    command: &ApprovedCommand,
    cargo_dependencies: Option<&CargoDependencies>,
) -> Result<PinnedCommand> {
    use std::os::unix::fs::MetadataExt;
    let executable =
        fs::canonicalize(&command.argv[0]).context("the executable is not available")?;
    refuse_wrapper(&executable, &command.argv)?;
    ensure!(
        !untrusted_roots
            .iter()
            .any(|root| executable.starts_with(root)),
        "the executable must be outside the repository and the home directory"
    );
    let bytes = BoundedRegularReader::read_tree_no_follow_validated(
        &executable,
        MAX_EXECUTABLE_BYTES,
        |metadata| {
            ensure!(
                metadata.mode() & 0o111 != 0 && metadata.mode() & 0o022 == 0,
                "the executable must be executable and not writable by group or others"
            );
            Ok(())
        },
    )?;
    let executable_sha256 = digest(&bytes);
    if command.require_libtest_result {
        ensure!(
            command.argv.len() == 6
                && command.argv[1..5] == ["test", "--offline", "--locked", "--lib"],
            "a libtest check must be: cargo test --offline --locked --lib <filter>"
        );
        let pinned = cargo_dependencies
            .context("a libtest check needs pinned cargo_dependencies")?
            .validate(repo, &executable)?;
        ensure!(
            pinned == executable_sha256,
            "the Cargo executable changed while it was pinned"
        );
    }
    let mut argv = command.argv.clone();
    argv[0] = executable
        .to_str()
        .context("the executable path is not UTF-8")?
        .to_string();
    Ok(PinnedCommand {
        id: command.id.clone(),
        argv,
        require_libtest_result: command.require_libtest_result,
        executable_sha256,
        command_sha256: digest(&serde_json::to_vec(command)?),
    })
}

/// Refuse a run that the bound checks can never authorize, before it exists.
pub(super) fn require_supported_run(
    repo: &Path,
    runtime: SupervisorRuntime,
    primary_worktree: bool,
    allow_dirty_primary: bool,
) -> Result<()> {
    let Some(bound) = captured_binding() else {
        return Ok(());
    };
    ensure!(
        bound.repo == fs::canonicalize(repo)?,
        "owner checks are bound to a different repository than this supervise run"
    );
    ensure!(
        runtime != SupervisorRuntime::Fake,
        "owner checks cannot authorize Fake execution"
    );
    ensure!(
        !primary_worktree,
        "owner checks need an isolated worktree, not the primary worktree"
    );
    ensure!(
        !allow_dirty_primary,
        "owner checks need a clean primary worktree; run without --allow-dirty-primary"
    );
    Ok(())
}

/// The checks that a run started with.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BindingRecord {
    run_id: String,
    identity: Identity,
}

/// The tag covers the exact payload text, not a re-encoded value.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedBinding {
    payload: String,
    tag: AuthenticationTag,
}

fn signed_binding(repo: &Path, run_id: &RunId, identity: &Identity) -> Result<SignedBinding> {
    let payload = serde_json::to_string(&BindingRecord {
        run_id: run_id.as_str().to_string(),
        identity: identity.clone(),
    })?;
    let tag =
        repository_authenticator_key_only(repo)?.sign(BINDING_TAG_DOMAIN, payload.as_bytes())?;
    Ok(SignedBinding { payload, tag })
}

pub(super) fn archive_current(
    writer: &mut ArtifactRunWriter,
    repo: &Path,
    run_id: &RunId,
) -> Result<()> {
    if let Some(bound) = captured_binding() {
        writer.write_json(
            BINDING_ARTIFACT,
            &signed_binding(repo, run_id, &bound.identity)?,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
    }
    Ok(())
}

/// Work that continues a run must keep the checks which that run started with.
/// The archived record only adds this requirement. It never supplies a command
/// or a path, because it is stored inside the repository. Its tag shows a change.
/// A removed record is only noticed by the manifest of a finalized source run.
pub(super) fn require_continued(repo: &Path, run_id: &RunId) -> Result<()> {
    let run_dir = crate::artifacts::run_dir(repo, RunArtifactFamily::Supervise, run_id);
    let record = BoundedRegularReader::read_relative_optional(
        &run_dir,
        BINDING_ARTIFACT,
        MAX_BINDING_BYTES as u64,
    )?;
    require_archived(repo, run_id, record.as_deref())
}

pub(super) fn require_continued_from_writer(
    writer: &ArtifactRunWriter,
    repo: &Path,
    run_id: &RunId,
) -> Result<()> {
    let record =
        writer.read_optional_authenticated(Path::new(BINDING_ARTIFACT), MAX_BINDING_BYTES)?;
    require_archived(repo, run_id, record.as_deref())
}

fn require_archived(repo: &Path, run_id: &RunId, record: Option<&[u8]>) -> Result<()> {
    let Some(record) = record else {
        return Ok(());
    };
    let signed: SignedBinding =
        serde_json::from_slice(record).context("the archived owner checks are invalid")?;
    repository_authenticator_key_only(repo)?
        .verify_tag(BINDING_TAG_DOMAIN, signed.payload.as_bytes(), &signed.tag)
        .context("the archived owner checks are not authentic")?;
    let archived: BindingRecord =
        serde_json::from_str(&signed.payload).context("the archived owner checks are invalid")?;
    ensure!(
        archived.run_id == run_id.as_str(),
        "the archived owner checks belong to another run"
    );
    require_same_checks(&archived.identity)
}

fn require_same_checks(archived: &Identity) -> Result<()> {
    ensure!(
        captured_binding().is_some_and(|bound| bound.identity == *archived),
        "this run started with owner checks that are now missing or changed; pass the same \
         unchanged --owner-checks file or start a new run"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckReceipt {
    id: String,
    argv: Vec<String>,
    executable_sha256: String,
    command_sha256: String,
    observation: CommandObservation,
}

/// The durable result for one candidate. It starts as unknown, so an interrupted
/// check never looks like a passed one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u32,
    run_id: String,
    assignment_id: String,
    policy_sha256: String,
    candidate: Option<CandidateValidationBinding>,
    candidate_revalidated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    commands: Vec<CheckReceipt>,
}

impl Receipt {
    fn unknown(
        run_id: &RunId,
        assignment_id: &str,
        identity: &Identity,
        candidate: Option<&SupervisorCandidateInspection>,
    ) -> Self {
        Self {
            version: RECEIPT_VERSION,
            run_id: run_id.as_str().to_string(),
            assignment_id: assignment_id.to_string(),
            policy_sha256: identity.policy_sha256.clone(),
            candidate: candidate.map(|candidate| candidate.binding.clone()),
            candidate_revalidated: false,
            error: None,
            commands: identity
                .commands
                .iter()
                .map(|command| CheckReceipt {
                    id: command.id.clone(),
                    argv: command.argv.clone(),
                    executable_sha256: command.executable_sha256.clone(),
                    command_sha256: command.command_sha256.clone(),
                    observation: CommandObservation::unknown("the owner check has not completed"),
                })
                .collect(),
        }
    }

    fn passed(&self) -> bool {
        self.candidate_revalidated
            && self.error.is_none()
            && self.candidate.is_some()
            && !self.commands.is_empty()
            && self
                .commands
                .iter()
                .all(|check| check.observation.status == CommandObservationStatus::Passed)
    }

    /// Why the candidate is refused, naming each check that did not pass.
    fn refusal(&self) -> String {
        let mut reasons = self
            .commands
            .iter()
            .filter(|check| check.observation.status != CommandObservationStatus::Passed)
            .map(|check| {
                let status = match check.observation.status {
                    CommandObservationStatus::Failed => "failed",
                    _ => "has no result",
                };
                match check.observation.exit_code {
                    Some(code) => format!("'{}' {status} with exit code {code}", check.id),
                    None => format!("'{}' {status}", check.id),
                }
            })
            .collect::<Vec<_>>();
        match &self.error {
            Some(error) => reasons.push(error.clone()),
            None if !self.candidate_revalidated => reasons.push(
                "the candidate, the owner checks or an executable changed during the checks"
                    .to_string(),
            ),
            None => {}
        }
        reasons.join("; ")
    }

    fn report(&self, paths: &[PathBuf], report: &mut OrchestratorReviewReport) -> bool {
        let passed = self.passed();
        for check in &self.commands {
            let check_passed = check.observation.status == CommandObservationStatus::Passed;
            report.validation_results.push(ValidationResult {
                name: format!("owner check: {}", check.id),
                status: if check_passed && self.candidate_revalidated {
                    ReviewStatus::Succeeded
                } else {
                    ReviewStatus::Failed
                },
                command: check.argv.clone(),
                message: Some(format!(
                    "parent-bound observation {}: {:?}",
                    check.command_sha256, check.observation.status
                )),
            });
        }
        if !passed {
            report.status = ReviewStatus::Failed;
            report.accepted = false;
            report.rejected = true;
            report.findings.push(Finding {
                severity: FindingSeverity::Error,
                message: format!(
                    "owner checks rejected the candidate before review: {}",
                    self.refusal()
                ),
                paths: paths.to_vec(),
            });
            report.remaining_risk =
                "the candidate did not pass every check that the owner requires".to_string();
            report.next_safe_action = format!(
                "read {}, fix the cause and run the goal again",
                receipt_path(&self.assignment_id).display()
            );
        }
        passed
    }
}

fn receipt_path(assignment_id: &str) -> PathBuf {
    Path::new("reports").join(format!("{assignment_id}-owner-checks.json"))
}

fn retain(context: &AssignmentExecutionContext<'_, '_>, receipt: &Receipt) -> Result<()> {
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        writer.write_json(
            receipt_path(&receipt.assignment_id),
            receipt,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(())
    })
}

/// Run every bound check on the parent-captured candidate before review. Returns
/// `false` after rejecting the report, which makes the assignment terminal.
pub(super) fn check_candidate(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    candidate: Option<&SupervisorCandidateInspection>,
    report: &mut OrchestratorReviewReport,
) -> bool {
    let assignment = &preflight.assignment;
    gate(assignment, report, |bound| {
        let mut receipt = Receipt::unknown(
            &context.options.run_id,
            &assignment.id,
            &bound.identity,
            candidate,
        );
        let checked = retain(context, &receipt)
            .and_then(|()| bound.run(context, preflight, candidate, &mut receipt));
        if let Err(error) = checked {
            receipt.error = Some(format!("{error:#}"));
        }
        // A result that cannot be stored cannot support acceptance.
        if let Err(error) = retain(context, &receipt) {
            receipt.error = Some(format!("the receipt could not be stored: {error:#}"));
        }
        receipt
    })
}

/// Apply the result of `check` where checks are due. A failed report is already
/// rejected and keeps its own failure class, evidence and next action.
fn gate(
    assignment: &OrchestratorAssignment,
    report: &mut OrchestratorReviewReport,
    check: impl FnOnce(&BoundOwnerChecks) -> Receipt,
) -> bool {
    if assignment.phase != AssignmentPhase::Execution || report_failed(report) {
        return true;
    }
    let Some(bound) = captured_binding() else {
        return true;
    };
    check(&bound).report(&assignment.assigned_paths, report)
}

impl BoundOwnerChecks {
    /// Whether the policy, its commands and executables are still the bound ones.
    fn is_unchanged(&self) -> bool {
        resolve(&self.repo, &self.source)
            .is_ok_and(|identity| identity.as_ref() == Some(&self.identity))
    }

    fn run(
        &self,
        context: &AssignmentExecutionContext<'_, '_>,
        preflight: &AssignmentExecutionPreflight<'_>,
        candidate: Option<&SupervisorCandidateInspection>,
        receipt: &mut Receipt,
    ) -> Result<()> {
        use crate::merge::{ApplyMode, SafetyCheckStatus::Passed};
        require_supported_run(
            context.repo,
            context.options.runtime,
            context.execution_target.is_some(),
            context.options.allow_dirty_primary,
        )?;
        let candidate = candidate.context("the candidate evidence is missing")?;
        let lease = preflight
            .worktree_write_lease
            .as_ref()
            .context("the candidate has no isolated write lease")?;
        ensure!(
            candidate.binding.agent_id == preflight.assignment.id,
            "the candidate belongs to another assignment"
        );
        ensure!(
            self.is_unchanged(),
            "the owner checks or an executable changed after the run started"
        );
        let allowed = MAX_COMMAND_SECONDS.saturating_mul(self.identity.commands.len() as u64);
        let seconds = context
            .budget_ledger
            .report()?
            .remaining
            .max_duration_seconds
            .map_or(allowed, |remaining| {
                remaining.saturating_sub(1).min(allowed)
            });
        ensure!(seconds > 0, "the run has no time left for the owner checks");
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let preview = crate::merge::preview_merge_apply_with_evidence_and_write_lease(
            crate::merge::MergePreviewOptions {
                collect: MergeCollectOptions {
                    repo: context.repo.into(),
                    agent_id: preflight.assignment.id.clone(),
                    claimed_paths: preflight.assignment.assigned_paths.clone(),
                    include_full_diff: true,
                    diff_summary_char_limit: 1,
                    validations: Vec::new(),
                },
                forces: crate::merge::MergeForceOptions::default(),
                require_validation: false,
                review_intent: crate::merge::MergeApplyReviewIntent::default(),
            },
            ValidationEvidenceBundle::default(),
            lease,
        )?;
        ensure!(
            preview.candidate.validation_binding == candidate.binding,
            "the candidate changed before the owner checks"
        );
        // An unchanged candidate has nothing to apply and is checked as the base.
        let safety = &preview.safety;
        ensure!(
            safety.dirty_primary.status == Passed
                && safety.primary_state_unchanged.status == Passed
                && (preview.candidate.raw_diff.is_empty()
                    || (safety.apply_check.status == Passed
                        && safety.apply_mode == ApplyMode::Direct)),
            "the candidate cannot be applied directly to a clean unchanged primary worktree"
        );
        let cancellation = preflight.managed_process_cancellation().cancellation();
        for (command, check) in self.identity.commands.iter().zip(&mut receipt.commands) {
            check.observation = crate::merge::held_out::run_check(
                &preview,
                &command.argv,
                deadline,
                cancellation,
                command.require_libtest_result,
                // Other programs never see the pinned Cargo inputs.
                self.identity
                    .cargo_dependencies
                    .as_ref()
                    .filter(|_| command.require_libtest_result),
            );
        }
        #[cfg(test)]
        BEFORE_REVALIDATION.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        receipt.candidate_revalidated = inspect_assignment_candidate(context, preflight)?.binding
            == candidate.binding
            && self.is_unchanged()
            && !cancellation.is_cancelled()
            && Instant::now() < deadline;
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[path = "owner_checks/tests.rs"]
mod tests;
