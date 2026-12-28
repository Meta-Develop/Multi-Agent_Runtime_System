# Windows and WSL2 qualification

This procedure covers [Windows route readiness][route] and the
[stateless WSL storage budget][storage]. Follow the
[operator quickstart](../OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
for installation, account setup, and launcher arguments.

Writable supervision with external repository state requires an explicitly
selected worktree root: a guarded Windows-drive root under `/mnt/<drive>` or a
Linux ext4 root. The coordinator can import a validated candidate into the
canonical repository. Both layouts passed live writable execution,
candidate recovery and storage checks on 2026-12-26.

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

**Managed worktree placement.** [Storage issue #1144][storage] places managed
worktrees on Windows NVMe. Two placements are supported:

| Placement | `--worktree-root` | Requirements |
| --- | --- | --- |
| Guarded Windows drive (#1144 primary) | `/mnt/i/mars-worktrees/<repo>` | `mars wsl exec` only (the Python launcher refuses it); global `--state-dir` on Linux; forwarded machine-global config and runtime root ID for `run`; separate from the repository and `--state-dir`; the DrvFs mount has writable `metadata` and `umask=077` (or `fmask=077,dmask=077`); the root exists, is reached without symlinks, and is owned by the WSL user with mode `0700` |
| Linux ext4 | `/srv/mars-worktrees/<repo>` | Owner-owned `0700` directory on a native Linux filesystem, preferably a separate persistent mount outside the distro root |

For a Windows-drive root, the native route runs a read-only guest probe before
launch, and the guest MARS rechecks mount options, owner, mode and bind-mount
aliases before it creates or reuses a managed worktree. `--state-dir`,
`state_root` and the machine-global runtime root are never admitted on DrvFs.
`renameat2` and `O_TMPFILE` remain unsupported on DrvFs, and operations that
need them fail closed. Verify the actual UID, modes and
Git paths in the selected guest. The quickstart documents the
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
recorded `systemctl` and `systemd-run` stand-ins and a stand-in cgroup
root. They cover literal `$` handling on systemd 253 and 255, an already
closed pipe with a buffered authorization line, release before scope
registration, descendant cleanup after the leader exits, and refusal to
confirm a stop when a cgroup is populated or inaccessible. Route tests
also cover deadline and cancellation at process boundaries. Setup tests
cover checkout replacement, in-place redirection of Git metadata, a
nested checkout that loses its metadata, and a selection changed from A
to B and back to A while doctor runs. On macOS, store tests cover refused ACL grants on
the checkpoint, the lock and the directory, and refused creation beneath an
inheritable grant. The Windows-only process code is in
`crates/mars/src/wsl_route/native.rs`. It covers creation inside the Job Object for the
launch, every preflight probe and native doctor observations, the inherited
handle list, the lifetime pipe and its authorization line, console
cancellation, console window selection and system-directory resolution.
The anchored checkpoint storage and ACL checks are in
`crates/mars/src/first_run/store.rs`. These need native validation on a Windows 10 or
11 host with an ordinary (non-root) default guest user, systemd enabled in
`/etc/wsl.conf`, lingering enabled, Git, `/usr/bin/python3`, and a release
build of the same revision installed in the guest. Use a dedicated fixture checkout on a
Windows drive, for example `C:\fixtures\mars-qualification`, that the
guest reaches as `/mnt/c/fixtures/mars-qualification`.

The 2026-12-26 receipt covers steps 1–8. Step 9 is a separate fault
injection procedure. Retain the commands, outputs, exit codes and screenshots
as evidence.

Qualification must preserve existing state. Leave the default
`%LOCALAPPDATA%\MARS` and any existing checkpoint untouched, and pass an
isolated checkpoint to every `mars setup` command. It must name a new
directory strictly inside `%LOCALAPPDATA%`:

~~~powershell
$checkpoint = "$env:LOCALAPPDATA\MARS-qualification-$(Get-Date -Format yyyyMMddHHmmss)\first-run.json"
~~~

Remove only that directory when qualification ends.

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

   Repeat by hand with the installed binary. Use a separate checkpoint for
   each doctor case. The helper below starts each case and leaves
   `RunDoctorCheck` pending. Supply an absolute path for each checkpoint.

   ~~~powershell
   function Initialize-SetupCheckpoint($path) {
       mars setup --json --checkpoint $path start
       if ($LASTEXITCODE) { throw 'Setup start failed' }
       foreach ($step in 'detect-prerequisites', 'prepare-execution-backend', 'connect-provider') {
           mars setup --checkpoint $path record $step --completed 'Observed for qualification'
           if ($LASTEXITCODE) { throw "Setup record failed for $step" }
       }
   }
   function New-DoctorCheckpoint($path, $linux, $repo) {
       Initialize-SetupCheckpoint $path
       mars setup --json --checkpoint $path select-repository --distro $linux $repo
       if ($LASTEXITCODE) { throw 'Setup selection failed' }
   }
   New-DoctorCheckpoint $checkpoint $distro $fixture
   mars setup --json --checkpoint $checkpoint doctor
   ~~~

   Confirm that the successful checkpoint records `wsl_selection` with the
   distribution and guest path, a `checkout_identity` and a completed
   `RunDoctorCheck`.

   - Test a non-checkout path, a nested directory and a WSL1 distribution
     at selection. Use `Initialize-SetupCheckpoint` with a separate path
     to start with `SelectRepository` pending.
   - For each doctor refusal, use `New-DoctorCheckpoint` with a fresh path
     next to `$checkpoint`. Confirm that the case starts at
     `RunDoctorCheck`, compare the checkpoint bytes before and after doctor,
     and require them to match. Test doctor with another `--distro`. In a
     separate case, move only the disposable fixture aside and put a fresh
     clone at its path before running doctor. Require the "not the verified
     selection" refusal and the `select-repository --replace` remedy, then
     restore the fixture. In two more cases, remove either `wsl_selection`
     or `checkout_identity` from that case's JSON before taking the
     before snapshot and require the `--replace` remedy.
   - To test an unreachable user manager, use the disposable distribution
     from step 9 and select its fixture into its own pending checkpoint
     before fault injection. Run doctor while the manager is unreachable
     and confirm an actionable block. Restore the manager as in step 9.
3. **ACL refusal and private creation.** Step 2 created the isolated
   checkpoint directory. Run `icacls` on that directory, `first-run.json`
   and `first-run.json.lock`. Each must show the user as owner and only the
   user, `SYSTEM` and `Administrators`. The entries must not be inherited
   (no `(I)` flag). Add a grant for another account to the file, then to
   the directory, and confirm that
   `mars setup --checkpoint $checkpoint status` refuses the checkpoint each
   time. Remove the grants afterwards.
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
7. **Cleanup during a cold start.** Never terminate, shut down or reset a
   distribution for this step, because that would end unrelated sessions.
   Run it only while the selected distribution is already stopped: close
   only sessions you opened for qualification, then wait until
   `wsl.exe --list --running` no longer lists it (WSL stops an idle
   distribution on its own). If other sessions keep it running, skip this
   step on that distribution and record why; it may instead run on a
   separate distribution created only for qualification.
   - **Deadline during startup.** From the stopped state, run
     `mars wsl exec --timeout 1 ...`, so the timeout fires while the guest
     boots, a preflight probe runs or the scope registers. The exit status
     must be 124 and the message must report a timeout, not a probe failure.
   - **Cold start within the deadline.** Wait until the distribution is
     stopped again, then run the doctor command with `--timeout 900`. It
     must complete with the guest doctor JSON, not a probe timeout.
   - **Cancellation during startup.** From the stopped state, press Ctrl+C
     while the guest boots. The exit status must be 130.

   After each run, apply the checks listed after step 8.
8. **Cleanup during active execution, preserving existing state.** Leave the
   selected distribution running and never terminate it here. Open an
   unrelated session with `wsl.exe -d $distro -- sleep 3600` and keep it
   running throughout. Run the long command with `--timeout 5` (exit status
   124), with Ctrl+C (exit status 130), with console window close, and by
   ending the launcher from Task Manager. Then check a scope leader that
   exits before its descendant. In the guest, save the wrapper script, which
   is element 8 of the `argv` printed by `mars wsl plan`, in a new guest
   scratch file. Run `route=$(mktemp "${TMPDIR:-/tmp}/mars-route.XXXXXXXX")`
   and paste the full script into that file. Then run the following in the
   same guest shell:

   ~~~sh
   unit="mars-wsl-route-manual-${route##*.}"
   { printf '%s\n' "$unit"; sleep 30; } |
     sh "$route" / "$unit" /bin/sh -c 'sleep 600 & exit 3'
   status=$?
   rm -- "$route"
   printf 'wrapper exit status: %s\n' "$status"
   ~~~

   It must exit 3, report that it stopped processes left in the scope, and
   leave no `sleep 600` process.

   Compare the guest unit listing before and after each run in steps 7 and
   8 with `systemctl --user list-units --all 'mars-wsl-route-*'`. Require
   that none of the run's units remain and that pre-existing units are
   untouched. Confirm that no process from the fixture command remains, using
   `ps -ef` in the guest, and that no `wsl.exe` child of the launcher
   remains. In step 8 the unrelated `sleep 3600` session must still be
   running, as `wsl.exe --list --running` and `ps -ef` show; end it
   yourself afterwards.
9. **Reported cleanup failure.** Use a dedicated disposable WSL2
   distribution with a private test user, fixture, and no unrelated sessions
   or workloads. Keep a second guest shell open for fault injection and
   recovery. Before the launch, confirm that
   `systemctl --user list-units --all --plain --no-legend 'mars-wsl-route-*.scope'`
   returns no units. Start one long route in this distribution, repeat the
   listing, and record its single full unit name (including `.scope`).
   Stop here if you cannot identify exactly one unit created by the launch.

   In the second shell, record which of `dbus.socket` and `dbus.service`
   are active, then run `systemctl --user stop dbus.socket dbus.service`.
   Confirm that `systemctl --user show-environment` fails. Press Ctrl+C
   in the launcher and require the error "could not be confirmed stopped".
   Wait for the launcher to return before restoring the bus. For an
   isolated systemd distribution, recover via a root shell in that same
   distribution, for example `wsl.exe -d $faultDistro -u root` where
   `$faultDistro` names the disposable distribution. Run
   `systemctl restart "user@$test_uid.service"` with the test user's numeric
   UID recorded before injection, then verify `systemctl --user show-environment`
   from the test user's shell and restore any previously active bus units.
   If the recorded scope still exists, stop it by its exact recorded name,
   `systemctl --user stop -- "$unit"`. Check that the exact scope and
   fixture processes are gone. For the doctor case in step 2, use the same
   injection and recovery with its own checkpoint and no long route.

## Evidence and remaining qualification

The live [route][route] and [storage][storage] criteria for #1116 and
#1144 were satisfied at `2e5d926a`. Clean-host installer and GUI lifecycle
checks remain under #1119. Cold and warm Cargo timings remain unmeasured.

To repeat the comparison, use the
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
reviewed fixture on the intended DrvFs layout, once with a guarded
Windows-drive `--worktree-root` and once with a Linux ext4 root. For the
Windows-drive run, also record the guest mount options, the root's owner and
mode, the `drvfs_worktree_root` warning, any fail-closed `renameat2` or
`O_TMPFILE` refusal, and refusals for a root without `metadata` and a root with
mode `0770`. If an existing gate refuses
the run, retain the exact refusal.

## 2026-12-26 native Windows 11 + WSL2 qualification (#1144, #1116)

Both x86_64 release builds reported `mars 0.4.0`, `source_state=clean`
and revision `2e5d926ad29d816cca95b8dc1507dfa6b798adc0`.

| Binary | SHA-256 |
| --- | --- |
| Windows `mars.exe` | `f8bd1449d0af762e557aa65ae6996c1e0091dcd172e84d0f02d1f907865bd6e3` |
| WSL2 Linux `/usr/local/bin/mars` | `aaf9cee26f47c3621e46d56a246eb54ed5fa619c1657d76dbb058848fae82ca2` |

Windows passed `cargo fmt --check`, `cargo check --locked --all-targets`,
`repository_state::` (8/8), `wsl_route::` (33/33), `first_run::` (36/36),
`cli::setup_commands::` (15/15) and `test_mars_wsl_setup.py` (103 OK).

The official `scripts/wsl/mars-wsl-setup.ps1 -Apply -ReplaceExistingMars -Json`
installed the guest binary in a stateless Ubuntu 24.04 WSL2 distribution
and returned `ready=true`. The guest ran systemd 255 (`255.4-1ubuntu8.19`,
`default-hierarchy=unified`). DrvFs passed the `metadata;umask=077` check.
A separate persistent ext4 mount held `repository_state_root` and `state_root`.

### Fixes and native checks

- `db87ff01` corrected `mount_roots_may_alias` to admit disjoint WSLg
  subtree bind mounts while failing closed on possible aliases.
- `2e5d926a` closed open `ReservedDirectory` handles before `libc::renameat`
  on DrvFs/9p. The DrvFs-only `AT_REMOVEDIR` fallback revalidates the lock
  before removing empty staging or reservation directories. The `safe_state`
  tests passed on Linux (11/11) and macOS (7/7).

Native steps 1–8 verified doctor parity (`ready=true`), refusal of mode
`0770`, checkpoint ACLs, literal arguments, headless launch
(`MainWindowHandle == 0`) and Job Object containment with `Stop-Process`.
Cold start exited 124 at a 1s timeout and passed with 900s. Active
scope-leader wrapper cleanup terminated `sleep 600` and exited 3.

### Live worktree comparison

Both runs exited 0 for run and collect with `status=succeeded`,
`run_lifecycle=finalized`, `accepted=true`, `publishable=true` and
`usage_complete=true`. In each case 3/3 independent auditors accepted,
`git apply` succeeded cleanly and 5/5 unittest cases passed.

1. **Guarded Windows NVMe DrvFs** (`qual-wsl-drvfs-1`, Vibe 3.2.4, 486.12s).
   `--worktree-root /mnt/<drive>/.../worktrees/fixture` emitted
   `drvfs_9p_repository` and `drvfs_worktree_root` warnings. The 1,197 B
   patch had SHA-256
   `c1548b90a10e1343055128a539c089243ecbcf82f3e053ac833b2b1d2ab74cfa`.
   The separation guard refused a root switch on the same repository while
   a prior worktree remained registered.
2. **Linux ext4** (`qual-wsl-ext4-2`, 489.05s). A separate clean fixture used
   `--worktree-root /srv/.../worktrees/fixture-ext4`. The 1,198 B patch had
   SHA-256 `22286171844eb2129ea304126d6f346bf60498d207ceb4fc7d6f26cf3e792b2c`.

| Run | Worker tokens (in / out) | Auditor tokens (in / out) | `total_usage` |
| --- | ---: | ---: | ---: |
| 1 | 82,064 (80,821 / 1,243) | 48,180 (46,771 / 1,409) | 130,244 |
| 2 | 103,882 (102,203 / 1,679) | 72,127 (69,778 / 2,349) | 176,009 |

DrvFs took 178× as long as ext4 for small-file creation and 491.6× as long
for warm `git status`. Provider latency dominated supervised wall time
(486.12s vs 489.05s). **Option A** qualifies as the default for ordinary
supervised tasks, with canonical repositories and worktrees on Windows NVMe.
An Option A′ scratch VHD remains opt-in for heavy Rust `CARGO_TARGET_DIR` builds.

### Stateless storage budget

Both measurements stayed below 5 GiB (5,368,709,120 B). Host `ext4.vhdx`
size and allocation each remained 3,287,285,760 B (3.062 GiB), with 0 B
growth across both runs. Zero `mars-*` systemd units remained.

| Guest root `statvfs` | Bytes used | GiB |
| --- | ---: | ---: |
| Before | 2,576,187,392 | 2.399 |
| After Run 1 | 2,580,160,512 | 2.403 |
| After Run 2 | 2,586,890,240 | 2.409 |

[route]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1116
[storage]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1144
