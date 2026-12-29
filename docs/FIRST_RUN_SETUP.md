# First-run setup

Install the global `mars` CLI using the [packaging guide](PACKAGING.md)
([CLI packaging #220](https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/220)).
Prepare Git, a supported provider CLI and account, an explicitly selected
repository, and owner-private persistent control state and temporary storage.
Keep credentials in the provider's supported sign-in storage, never in setup JSON.

## Choose the execution backend

- **Windows / WSL2:** detect an available headless WSL2 Linux backend first.
  Preserve existing user distributions; do not unregister, replace or reset them.
  Missing OS features may require approval and a separately approved restart.
  Verify systemd, cgroup v2 and private temporary storage in the guest. Follow
  the quickstart's WSL storage rules: persistent control state must survive
  reboots; transient staging must remain separate.
- **Linux:** diagnose the systemd user session, cgroup v2 containment, provider
  CLI identity, filesystem permissions and persistent/private storage placement.
  Resolve missing prerequisites before running work.
- **macOS (interim):** run the coordinator inside a Linux VM or on a Linux host.
  Use `--ssh-trust` only from that Linux coordinator to target explicitly trusted
  remote Linux workers; a coordinator running natively on macOS rejects the flag.
  Verify the Linux coordinator's and workers' prerequisites and the
  [supervised SSH trust contract](qualification/supervised-ssh.md). Native macOS
  execution remains unqualified; a packaged binary alone does not qualify it.
  See the [interim Linux route](qualification/macos.md#interim-supported-route).

## Follow the ordered plan

`mars setup start` creates the plan for this host (`--platform windows-wsl2`,
`linux` or `macos-interim` overrides detection); the library entry point is
`first_run::FirstRunCheckpoint::new(platform)`. The steps are:

1. `DetectPrerequisites`: identify missing prerequisites and required approvals
   (`mars setup detect` records this step automatically).
2. `PrepareExecutionBackend`: prepare and verify the selected Linux backend.
3. `ConnectProvider`: verify the CLI and complete provider sign-in.
4. `SelectRepository`: verify and record the top level of a Git checkout by
   absolute path in the backend's namespace.
5. `RunDoctorCheck`: run `mars doctor --repo PATH`, resolve failures and review warnings.
6. `FirstReviewedTask`: follow the [operator quickstart](OPERATOR_QUICKSTART.md)
   for a bounded task and record its independently reviewed result.

`mars setup` records observed outcomes; it is not an installer. Apart from the
read-only observations of `detect`, the read-only checkout verification of
`select-repository` and `mars setup doctor`, it performs no OS changes,
process launches, network access or deletion. The operator (or GUI) performs each operation and records it. Options
of `setup` itself (`--json`, `--checkpoint FILE`) come before the subcommand:

```text
mars setup [--json] [--checkpoint FILE] start [--platform PLATFORM]
mars setup [--json] status
mars setup [--json] detect [--no-record]
mars setup record STEP --completed SUMMARY
mars setup record STEP --needs-user-action os-approval|system-restart|provider-sign-in|repository-selection --instructions TEXT
mars setup record STEP --blocked REASON
mars setup confirm STEP --action KIND --summary TEXT
mars setup clear STEP
mars setup select-repository [--replace] [--distro NAME] ABSOLUTE_PATH
mars setup doctor [--distro NAME] [--wsl-mars PATH]
mars setup check-uninstall-plan PLAN.json
```

`STEP` is the kebab-case step name, for example `detect-prerequisites` or
`run-doctor-check`.

### Automatic prerequisite detection

`mars setup detect` inspects this host's prerequisites read-only and records
`DetectPrerequisites`. It installs nothing, never elevates or opens a window,
never starts or boots a VM or WSL distribution, does not execute provider CLIs
or `limactl`, and never invokes the macOS VM bridge. Each check is `required`
or `advisory`, has the status `satisfied`, `missing` or `unknown`, and, when
unsatisfied, a structured remedy of kind `Install`, `Configure`, `OsApproval`
or `SystemRestart`. `--json` prints the report, the derived outcome and the
recording decision next to the usual status fields.

| Platform | Required checks | Advisory checks |
| --- | --- | --- |
| Linux | `systemd_user_session` (systemd init, owner-private `/run/user/<uid>`, user manager socket or bus), `cgroup_v2_delegation` (the user manager's delegated cgroup v2 kill/verification controls), `containment_helpers` (trusted root-owned fixed paths), `git` (trusted fixed path) | `provider_cli` (Codex or Claude Code at standard locations, presence only), `filesystem_readiness` (runtime root; DrvFs and state placement hints inside WSL) |
| macOS (interim) | `git` (trusted macOS executable policy), `linux_vm_tool` (`limactl` at fixed Homebrew paths, presence only) | `linux_vm_record` (stats `<LIMA_HOME or ~/.lima>/<MARS_LIMA_VM or mars-runtime (falling back to existing mars-linux)>/lima.yaml` and its host-agent PID file; status is never queried), `provider_cli` (CLIs and desktop apps) |
| Windows + WSL2 | `wsl_executable` (the OS system directory's `wsl.exe`, never `PATH`), `wsl2_distribution` (a hidden, contained `wsl.exe --list --verbose`; `MARS_WSL_DISTRO` or the WSL default must be WSL2; nothing is started) | `git` (Git for Windows; checkouts are verified with the guest's Git) |

Detection maps the report to the step outcome. When every required check is
satisfied it records `Completed`. A required OS approval (for example enabling
WSL through UAC) or a restart records `NeedsUserAction` with numbered steps.
Other unmet required checks record `Blocked` with numbered remediation steps.
Outcomes written by detection start with `read-only prerequisite detection:`.
Rerunning `mars setup detect` after resolving the cause supersedes its own
block, and confirms its own pending OS approval or restart once every required
prerequisite is observed. It never overrides an operator-recorded block or user
action (use `mars setup clear` or `mars setup confirm`), and never changes a
completed step. Without a checkpoint, with `--no-record`, or for a checkpoint
that plans another host's backend, it reports without writing. The observation
runs without the lock and is recorded only if the checkpoint did not change
meanwhile.

`mars setup select-repository` verifies the path in the checkpoint's backend
before recording it, and must run on that backend's host. On Linux and macOS
the path must be the top level of a non-bare local Git checkout. On Windows,
the route first checks that `--distro` (default `MARS_WSL_DISTRO`) is a single
installed WSL2 distribution. It then translates the path and requires guest
`git rev-parse --show-toplevel` to name the same directory. Selection also
binds the top-level directory, its `.git` entry, and the resolved Git and
Git common directories in the backend. A verified selection completes
`SelectRepository`. While that step is current, selecting again corrects a
typo. After completion, `--replace` replaces the selection.
That resets `RunDoctorCheck` and `FirstReviewedTask` to pending, so doctor
must run again for the new repository. Replacement is refused once setup is
complete.

`mars setup doctor` runs doctor against the selected repository and records
`RunDoctorCheck` as completed when no FAIL row remains, or as blocked with the
FAIL row ids. Before doctor runs, the selected path must still be the top
level of a checkout, without searching enclosing directories, and that
checkout must still have the recorded identity. A path that no longer
verifies (for example a nested checkout that lost its Git metadata) is
recorded as blocked, and doctor never falls back to an enclosing
repository. A different checkout at the same path or a checkpoint with an
older or missing identity requires `select-repository --replace`. Doctor
checks the checkout it opens, and setup checks the selection again after
doctor. If either check detects a change, the checkpoint remains unchanged.
On Linux and macOS setup runs the local doctor. Native macOS doctor
fails the `platform` row, so on the interim macOS route run setup inside the
Linux coordinator instead. On Windows it runs the guest doctor through the
`mars wsl exec` route. The guest doctor runs inside the same delegated systemd
user scope as supervised runs, with a 15-minute limit. The following are
recorded as actionable blocks: route refusals (missing, ambiguous or WSL1
distribution, translation or version-parity failures), a root guest user, an
unreachable guest user manager and a timeout. Invalid input and operator
cancellation record nothing.

## Resume after interruption

`mars setup` saves the checkpoint atomically after every successful transition
in owner-private persistent storage: `%LOCALAPPDATA%\MARS\first-run.json` on
Windows, `~/Library/Application Support/MARS/first-run.json` on macOS, and
`$XDG_STATE_HOME/mars/first-run.json` (default `~/.local/state/mars`) on Linux.
`--checkpoint FILE` overrides the path. Every check runs on opened handles,
never on paths alone:

- On Unix, the directory (`0700`), the checkpoint and its lock file (`0600`)
  must be owned by the user, with no group or other access, on every load and
  save.
- On macOS, mode bits do not bound access, so each opened directory and file
  must also carry no extended ACL allow entry (deny entries are accepted).
  Missing directories are created only beneath a parent without inheritable
  allow entries, so no grant is inherited at creation. Remove a refused ACL
  with `chmod -N`.
- On Windows, the checkpoint directory must be strictly inside the per-user
  `%LOCALAPPDATA%`. This is verified through existing ancestors before
  anything is created. The directory, the checkpoint, the lock and each staged
  file must be owned by the current user. Their DACL may grant access only to
  that user, `SYSTEM`, `Administrators` or `OWNER RIGHTS`. Run setup
  unelevated so the user owns new files.

Symbolic links, junctions, oversized files and invalid checkpoints are refused
rather than replaced. Each save is fsynced with its directory. Every
transition holds an exclusive lock on `first-run.json.lock` for its
load-change-save, so concurrent commands cannot lose a transition. Every
write stores a fresh random `transition` token. `doctor` and
`select-repository` observe without the lock. They record only if the
checkpoint, including its token, still equals the snapshot they started
from, so a selection changed from A to B and back to an identical A while
doctor ran is still detected. Otherwise they refuse
with "changed while this command ran", so a delayed doctor never overwrites a
newer recorded block. `mars setup start` resumes an existing checkpoint
unchanged. Library callers use `first_run::store::CheckpointStore` the same
way. Keep the checkpoint outside temporary directories. Reopen it with
`from_json()` after reboot, sign-in or interruption; schema version 1 rejects
unknown fields, invalid paths, reordered/duplicate steps and inconsistent progress.
Directly constructed or deserialized public fields require `validate()` too.

`next_resumable_step()` returns the first unfinished step, including its paused
or blocked status. Completed steps and the selected repository remain intact.
For `NeedsUserAction`, show the saved instructions and confirm the matching
`OsApproval`, `SystemRestart`, `ProviderSignIn` or `RepositorySelection` with
`complete_user_action()` only after observing completion. That call completes
the current step, so verify its remaining prerequisites first; if another
action is still needed, keep it paused. Select the repository with
`select_repository()` before completing its step; it may be corrected while
the step is current. `reselect_repository()` replaces a completed selection
before setup completes and resets the later steps to pending. For `Blocked`, resolve the
recorded cause and explicitly call `clear_blocked_step()` before retrying.
Later steps cannot bypass a pause or block. Never recreate a checkpoint just
to skip a failure. If interruption occurs before the caller saves an outcome,
reconcile the external operation's actual state before retrying it.

## Safe upgrade and uninstall

`mars setup check-uninstall-plan PLAN.json` validates the plan below and removes
nothing. Use `UninstallPlan` to declare MARS-owned runtime, cache and temporary roots in
`managed_paths`. Declare user repositories, user WSL distribution storage roots,
and unrelated system/home configuration in `preserved_user_assets`. User assets
are never removal targets. Preserve active control state and unresolved work
through upgrade; migrate it using the supported lifecycle before cleanup.

`validate()` rejects filesystem-root removal and component-wise overlaps in
either direction with any declared user asset, including Windows drive paths
when evaluated on Linux. Comparison conservatively folds case and rejects
relative paths, control characters, ambiguous dot components and UNC/double-slash
prefixes (`//...` or `\\...`). Sibling names sharing only a text prefix remain
distinct.

This is a lexical safety contract, not proof of ownership or authorization to
delete. Before actual cleanup, the caller must verify MARS ownership, resolve
symlinks, junctions, mount aliases and WSL host/guest path aliases, and declare
all protected assets in the corresponding namespaces. Distribution display
names are not storage paths. Never remove a user distribution or unrelated
home/system configuration to repair an installation.
