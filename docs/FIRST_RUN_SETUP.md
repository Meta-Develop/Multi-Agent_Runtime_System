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

1. `DetectPrerequisites`: identify missing prerequisites and required approvals.
2. `PrepareExecutionBackend`: prepare and verify the selected Linux backend.
3. `ConnectProvider`: verify the CLI and complete provider sign-in.
4. `SelectRepository`: record an absolute path in the backend's namespace.
5. `RunDoctorCheck`: run `mars doctor --repo PATH`, resolve failures and review warnings.
6. `FirstReviewedTask`: follow the [operator quickstart](OPERATOR_QUICKSTART.md)
   for a bounded task and record its independently reviewed result.

`mars setup` records observed outcomes; it is not an installer. Apart from
`mars setup doctor`, it performs no OS changes, process launches, network access
or deletion. The operator (or GUI) performs each operation and records it:

```text
mars setup start
mars setup status [--json]
mars setup record STEP --completed SUMMARY
mars setup record STEP --needs-user-action os-approval|system-restart|provider-sign-in|repository-selection --instructions TEXT
mars setup record STEP --blocked REASON
mars setup confirm STEP --action KIND --summary TEXT
mars setup clear STEP
mars setup select-repository ABSOLUTE_PATH
mars setup doctor [--distro NAME] [--wsl-mars PATH]
mars setup check-uninstall-plan PLAN.json
```

`STEP` is the kebab-case step name, for example `detect-prerequisites` or
`run-doctor-check`. `mars setup doctor` runs doctor against the selected
repository and records `RunDoctorCheck` as completed when no FAIL row remains,
or as blocked with the FAIL row ids. On Windows it runs the guest doctor through
`mars wsl exec`; on Linux and macOS it runs the local doctor. Native macOS doctor
fails the `platform` row, so on the interim macOS route run setup inside the
Linux coordinator instead.

## Resume after interruption

`mars setup` saves the checkpoint atomically after every successful transition
in owner-private persistent storage: `%LOCALAPPDATA%\MARS\first-run.json` on
Windows, `~/Library/Application Support/MARS/first-run.json` on macOS, and
`$XDG_STATE_HOME/mars/first-run.json` (default `~/.local/state/mars`) on Linux.
`--checkpoint FILE` overrides the path. On Unix the directory must be owned by
the user with mode `0700`, the file `0600`. On Windows the checkpoint must stay
inside the per-user `%LOCALAPPDATA%` tree, which relies on its inherited
per-user ACL. Symbolic links, oversized files and invalid checkpoints are
refused rather than replaced, and each save is fsynced with its directory. `mars setup start` resumes
an existing checkpoint unchanged. Library callers save `to_json()` output the
same way. Keep the checkpoint outside temporary directories. Reopen it with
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
`select_repository()` before completing its step. For `Blocked`, resolve the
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
