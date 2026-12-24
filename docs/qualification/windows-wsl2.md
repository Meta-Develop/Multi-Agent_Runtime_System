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

On Unix hosts the guest wrapper tests run the real wrapper script against
recorded `systemctl` and `systemd-run` stand-ins. They cover literal `$`
handling on systemd 253 and 255, a release before the scope exists, a
confirmed stop after release and a reported cleanup failure. The
Windows-only process code is in `src/wsl_route/native.rs`. It covers
creation inside the Job Object, the inherited handle list, the lifetime
pipe, console cancellation, console window selection and system-directory
resolution. The anchored checkpoint storage and ACL checks are in
`src/first_run/store.rs`. These need native validation on a Windows 10 or
11 host with an ordinary (non-root) default guest user, systemd enabled in
`/etc/wsl.conf`, lingering enabled, and a release build of the same
revision installed in the guest. Use a dedicated fixture checkout on a
Windows drive, for example `C:\fixtures\mars-qualification`, that the
guest reaches as `/mnt/c/fixtures/mars-qualification`.

Native qualification remains open until every step below passes on the
reviewed revision. Retain the commands, outputs, exit codes and screenshots
as evidence.

1. **Native all-target checks.** From a Developer PowerShell with the pinned
   toolchain (`rust-toolchain.toml`), run:

   ~~~powershell
   cargo fmt --all -- --check
   cargo check --locked --all-targets
   cargo clippy --locked --all-targets -- -D warnings
   cargo test --locked --lib wsl_route::
   cargo test --locked --lib first_run::
   cargo test --locked --lib cli::setup_commands::
   cargo test --locked --test setup_cli
   ~~~

   The store and CLI tests use an isolated `LOCALAPPDATA` under a temporary
   directory. `first_run::store` includes a check that a held checkpoint
   transaction makes its ancestor directories impossible to rename.
2. **Successful selection and routed doctor.** Run the opt-in qualification
   test against the fixture. It selects the checkout, checks the recorded
   binding, confirms that doctor with a different `--distro` is refused
   without recording, and requires a passing guest doctor:

   ~~~powershell
   $env:MARS_QUALIFICATION_WSL_DISTRO = $distro
   $env:MARS_QUALIFICATION_WSL_REPO = $fixture
   $env:MARS_QUALIFICATION_DOCTOR_PASS = '1'
   cargo test --locked --test setup_cli windows_wsl2_selection_and_doctor_qualification -- --nocapture
   ~~~

   Repeat by hand with the installed binary: `mars setup --json start`,
   record the first three steps, then
   `mars setup --json select-repository --distro $distro $fixture` and
   `mars setup --json doctor`. Confirm that
   `%LOCALAPPDATA%\MARS\first-run.json` records `wsl_selection` with the
   distribution and guest path and a completed `RunDoctorCheck`. Then
   confirm each refusal. A non-checkout path, a nested directory and a WSL1
   distribution are refused at selection. Doctor with another `--distro`
   and doctor after the fixture is moved and replaced by another checkout at
   the same Windows path are refused and require
   `select-repository --replace`. A stopped user manager is recorded as an
   actionable block. Edit a copy of an earlier checkpoint without
   `wsl_selection` and confirm that doctor requires `--replace`.
3. **ACL refusal and private creation.** Run `icacls %LOCALAPPDATA%\MARS`,
   and the same for `first-run.json` and `first-run.json.lock`. Each must
   show the user as owner and only the user, `SYSTEM` and `Administrators`.
   The entries must not be inherited (no `(I)` flag). Use a freshly
   deleted `%LOCALAPPDATA%\MARS` for this check. Add a grant for another
   account to the file, then to the directory, and confirm that
   `mars setup status` refuses the checkpoint each time.
4. **Literal arguments.** Run `mars wsl exec --distro $distro --repo
   $fixture -- status --run '$HOME' --json`. The guest refusal must name the
   literal run ID `$HOME`, not an expanded path. On the guest, record
   `systemd-run --version`.
5. **Headless startup.** For each launch below, run
   `mars wsl exec --distro $distro --repo $fixture -- doctor --repo . --json > out.json`
   and confirm that no console window appears at any point. While it runs,
   check `(Get-Process wsl).MainWindowHandle` from another session; it must
   be `0`. Launch it in turn:
   - from a scheduled task configured to "Run whether user is logged on or not",
     which has no console;
   - from MSYS2 or Git Bash `mintty`, a pseudoterminal without a Windows
     console;
   - from Windows Terminal with stdout and stderr redirected to files.

   Each `out.json` must contain the guest doctor JSON, and its
   delegated-cgroup row must pass inside the route's scope.
6. **Containment from creation.** Start a long command such as
   `mars wsl exec --distro $distro --repo $fixture -- doctor --repo .`
   with a fixture whose doctor takes longer. Within 100 ms, terminate the
   launcher with `Stop-Process -Force`. Repeat with a delay of a few
   seconds. In Process Explorer, confirm that the `wsl.exe` child belongs
   to the launcher's job before the launcher ends. After the launcher ends,
   confirm that no `wsl.exe` child remains:
   `Get-CimInstance Win32_Process -Filter "Name='wsl.exe'"` shows none
   started after the launch.
7. **Cleanup during startup and active execution.** Before these runs, open
   an unrelated session with `wsl.exe -d $distro -- sleep 3600` and keep it
   running throughout.
   - **During startup.** Run `wsl.exe --terminate $distro`, then
     `mars wsl exec --timeout 1 ...` so the timeout fires while the guest
     boots or the scope registers. The exit status must be 124.
   - **During active execution.** Repeat with `--timeout 5` on the long
     command (exit status 124), with Ctrl+C (exit status 130), with console
     window close, and by ending the launcher from Task Manager.

   After each run, check the guest with
   `systemctl --user list-units --all 'mars-wsl-route-*'`; it must list no
   unit. Confirm that no process from the fixture command remains, using
   `ps -ef` in the guest, and that no `wsl.exe` child of the launcher
   remains. The unrelated `sleep 3600` session must still be running, as
   `wsl.exe --list --running` and `ps -ef` show.
8. **Reported cleanup failure.** Start the long command, then make the
   guest user manager unreachable with
   `systemctl --user stop dbus.socket dbus.service`. Press Ctrl+C and
   confirm that `mars wsl exec` fails with "could not be confirmed stopped"
   instead of reporting a clean cancellation. Restore the user manager
   afterwards and stop any remaining `mars-wsl-route-*` unit by hand.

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
