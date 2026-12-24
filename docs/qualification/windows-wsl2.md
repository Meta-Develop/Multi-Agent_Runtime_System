# Windows and WSL2 qualification

This procedure covers [Windows route readiness][route] and the
[stateless WSL storage budget][storage]. Follow the
[operator quickstart](../OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
for installation, account setup, and launcher arguments.

Writable supervision with external repository state requires an explicitly
selected Linux worktree root. The coordinator can import a validated candidate
into the canonical repository. Live writable execution, payload recovery and
the storage budget still require qualification on the intended DrvFs mount.

## Readiness checks

Use matching Windows and Linux builds and an explicitly selected, already
running WSL2 distribution with an ordinary default user. From a headless
Windows command session, substitute paths to the matching binaries and a
dedicated fixture repository.

~~~powershell
$distro = 'ExampleLinux'
$fixture = 'C:\fixtures\mars-qualification'
$windowsMars = 'C:\tools\mars.exe'
$guestMars = '/usr/local/bin/mars'
$env:MARS_WSL_DISTRO = $distro

& $windowsMars doctor --repo $fixture --json
$route = @('--distro', $distro, '--repo', $fixture, '--wsl-mars', $guestMars)
& $windowsMars wsl plan @route -- doctor --repo . --json
& $windowsMars wsl exec @route -- doctor --repo . --json
# Equivalent Python launcher; it also takes --windows-mars.
python -B scripts/wsl/mars-wsl-run.py @route --windows-mars $windowsMars --plan -- doctor --repo . --json
python -B scripts/wsl/mars-wsl-run.py @route --windows-mars $windowsMars --execute -- doctor --repo . --json
~~~

- In the native doctor JSON, inspect `storage.observations.wsl_route`.
  The route reports WSL2 selection, systemd, cgroup v2 delegation, trusted
  executables, the private runtime directory, and build parity. Parity
  requires matching package versions and known, clean source revisions.
  Confirm the launcher's actual binary pair as well. Doctor discovers the
  guest executable independently of the wrapper's explicit overrides.
- The authentication row reports Codex home and file metadata for the guest
  exec environment. A private regular login marker on guest Linux storage
  is evidence of placement only. CAM, keyring, delegated user-service
  environment and provider validity require separate verification. Use the
  provider's supported guest login workflow and retain its state in WSL.
- The native DrvFs row inspects exposed guest mounts. Guest `mars doctor`
  checks the actual checkout, Git common directory and index paths. Review
  both outputs before running a writable fixture. A plain `wsl.exe --exec`
  observation can run under `/init.scope`. For containment evidence, run
  the guest check inside an already working delegated systemd user scope.

~~~bash
systemd-run --user --scope --quiet -p Delegate=yes -- \
  /usr/local/bin/mars doctor --repo /mnt/c/fixtures/mars-qualification --json
~~~

## Placement and retention

Start with Option A. Keep canonical repositories, bulk temporary files and
retained artifacts on Windows NVMe, accessed in WSL through `/mnt/<drive>`.

**Interim managed-worktree layout (not the #1144 target).** Until guarded
Windows-side managed worktrees exist, use a separate owner-owned `0700` Linux
directory for writable managed worktrees. [Storage issue #1144][storage]
requires managed worktrees on Windows NVMe. The route currently refuses a
`--worktree-root` under `/mnt/<drive>`. #1144 stays open until guarded
Windows-side worktree support, a stateless root VHDX under 5 GiB, and live
DrvFs versus ext4 timing evidence meet its acceptance criteria.
Qualify DrvFs with writable `metadata,umask=077`, with
no `fmask`/`dmask` override, and verify the actual UID, modes and Git paths
in the selected guest. The quickstart documents the
[configuration for a prepared guest](../OPERATOR_QUICKSTART.md#stateless-wsl2-storage-policy--5-gib).

Keep machine-global `state_root` and `repository_state_root` in separate
owner-private directories on persistent Linux storage, preferably outside the
distro root. Verify the expected mount after restart. Use `/run/user/<uid>`
for transient IPC and staging. When using the launcher, `--state-dir` before
the separator selects the exact configured `repository_state_root`. For
`run` pass the established `--machine-global-config` and
`--machine-global-runtime-root-id` after the separator. Select the worktree
directory in the config or pass `--worktree-root` after the separator. Use a
separate persistent Linux mount for checkouts that must survive a guest restart.
Validate the established binding before use. Preserve active runs, unresolved claims, effect journals
and migration records across restarts. Retain resolved evidence for at least
30 days after resolution under the
[existing retention procedure](../OPERATOR_QUICKSTART.md#stateless-wsl2-storage-policy--5-gib).

Use the guest root `statvfs` result as the guest usage measure. It must stay
strictly below 5,368,709,120 bytes. Record the host distro root VHDX file
length and allocated bytes separately, alongside guest usage, before and
after a representative run. Doctor's bounded temp inventory samples `/tmp`,
`/var/tmp`, `~/agent-work`, and both `mars-*` and legacy `maco-*` under the
guest home and its cache. A partial scan gives a lower bound on logical file
bytes. For an identified legacy checkout elsewhere, use its own Linux doctor
report to assess repository-local residue. Audit ownership, pending work,
unpushed refs and stashes before considering any reclaim.

## Native route verification on Windows

`mars wsl` and `mars setup` are covered offline on every host. Cargo accepts
one test-name filter per invocation:

~~~text
cargo test --locked --lib wsl_route::
cargo test --locked --lib first_run::
cargo test --locked --lib cli::setup_commands::
cargo test --locked --test setup_cli
~~~

The Windows-only process code is in `src/wsl_route/native.rs`, covering Job
Object containment, suspended start, the lifetime pipe, console cancellation
and system-directory resolution. The checkpoint ACL checks are in
`src/first_run/store.rs`. Both need these checks on a Windows host, with a
release build of the same revision installed in the guest:

1. Run `cargo clippy --locked --all-targets -- -D warnings` and the four test
   commands above on Windows. The store and CLI tests use an isolated
   `LOCALAPPDATA` under a temporary directory.
2. From a console, run `mars wsl exec --distro $distro --repo $fixture --
   --version`. It prints the guest identity and exits 0. Repeat with a guest
   build from another revision and confirm the refusal names the differing
   versions. Repeat with a WSL1 or unknown `--distro` and confirm the refusal
   happens before any guest command runs.
3. From a process with no console, for example a scheduled task running
   `mars wsl exec ... -- doctor --repo . --json > out.json`, confirm that no
   console window appears. Confirm that `out.json` contains the guest doctor
   JSON and that its delegated-cgroup row passes inside the route's scope.
4. `mars wsl exec --distro $distro --repo $fixture -- status missing --json`
   reaches the guest and returns its refusal and exit status.
5. Lifetime binding: start a long guest command such as `mars wsl exec
   --timeout 5 ... -- doctor --repo .`, using a fixture whose doctor takes
   longer. Confirm exit status 124 and that
   `systemctl --user list-units 'mars-wsl-route-*'` in the guest shows no
   remaining unit. Repeat with Ctrl+C (exit 130), and by ending the launcher
   process from Task Manager. In each case confirm that no `wsl.exe` child
   remains and that the guest scope is gone. An unrelated `wsl.exe` session
   opened beforehand must keep running.
6. Run `mars setup --json start`, `mars setup --json status`, record the
   earlier steps, and run `mars setup select-repository --distro $distro
   $fixture`. Then run `mars setup --json doctor --distro $distro`. Confirm
   that `%LOCALAPPDATA%\MARS\first-run.json` records `RunDoctorCheck`.
   Confirm that a non-checkout path, a WSL1 distribution and a stopped user
   manager are refused or recorded as actionable blocks.
   `mars setup select-repository --replace` resets the doctor step.
7. Run `icacls %LOCALAPPDATA%\MARS` and the same for `first-run.json`. Only
   the user, `SYSTEM` and `Administrators` may be granted access. Add a
   grant for another account and confirm that `mars setup status` refuses
   the checkpoint.

## Evidence and remaining qualification

Qualification on a physical Windows/WSL2 host remains open. Measure DrvFs
versus guest ext4 small-file creation and warm `git status` timings on the
target host, and confirm guest root `statvfs` stays below the 5 GiB budget
alongside the host VHDX allocated size. See [Storage issue evidence][storage]
for tracking details.

Keep Option A as the baseline. Evaluate Option A′ for `CARGO_TARGET_DIR`
after measuring the current route. Use the
[bounded benchmark](../OPERATOR_QUICKSTART.md#reproducible-option-a--a-measurement)
for small-file timings and a separately authorized, single-job Cargo check
and build for the same benign inputs on each filesystem. Compare cold and
warm `git --no-optional-locks status --short` on equivalent isolated
checkouts, keep the toolchain and inputs pinned, and record the target mount
and raw measurements. An Option A′ scratch VHD remains separate from the
guest root VHDX and carries only disposable Cargo output.

For end-to-end acceptance, run the [launcher qualification sequence](../OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
on a benign fixture with the intended account and machine-global config.
Record the Windows launcher and Linux build identities, translated checkout
and worktree paths, verified state/run-root mounts, delegated process
containment, run and collection receipts, and evidence of zero visible
console windows. Require writable external-state admission and a completed,
reviewed fixture on the intended DrvFs layout. If an existing gate refuses
the run, retain the exact refusal. Current source diagnostics and the
historical small-file figures leave live Windows-to-WSL execution, current
Cargo timings, and a qualified under-budget root VHDX open.

[route]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1116
[storage]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1144
