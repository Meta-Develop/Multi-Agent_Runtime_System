# macOS host qualification

Native macOS supports building MARS and running read-only host diagnostics.
Required containment refuses before spawning the target. Isolated Git commands
and Git/`gh` publication contexts also refuse. The publication contexts check
admission before provisioning their private runtimes or loading credentials.
The [interim supported route](#interim-supported-route) is documented and not
yet qualified on a physical Mac.

## Check a Mac

With the repository Rust toolchain and a Git checkout, run from the repository root.

```sh
cargo build --locked --bin mars &&
target/debug/mars doctor --repo "$PWD" --json
```

The command reports the architecture, trusted tool file observations, the
interim-route observations, and the containment result in
`storage.observations.macos_route`. The expected exit status is nonzero with
`MacOsHasNoReviewedProfile`.

`git`, `gh` and `codex` candidates are tried in `/opt/homebrew/bin` and
`/usr/local/bin` first; `git` and `gh` then fall back to `/usr/bin` and `/bin`.
`sh`, `env`, `sleep` and `stat` try the system entries first. System entries must
be root-owned and must not be symlinks. Homebrew entries may also be owned by
the effective user. Traversed directories and target files must not be group- or
world-writable. Every traversed component, including each symlink, must be owned
by root or (for Homebrew entries) the effective user; Unix symlink permission
bits are ignored. Directory symlinks are rejected, and leaf symlinks must resolve
inside the Homebrew prefix. A user-owned component reports `WARN`: the account
that runs MARS can replace that file. No `PATH` lookup is used. These checks run
no tool and prove nothing about protocol compatibility, login or launch
readiness.

State-file and machine-global claim primitives have Darwin implementations.
Machine-global relative paths must be ASCII, and case-only aliases are treated
as the same path. External repository-state binding still requires Linux. These
primitives do not admit a writable runtime on macOS.

Doctor also reports whether `limactl`, `orb` and `ssh` exist at fixed paths.
It does not execute or trust-check them, and presence is not readiness.

## Interim supported route

Run the whole workflow on Linux. macOS is only the terminal you connect from.
The route is prepared from the Linux requirements; it has not been run on a
physical Mac.

### Guest or host prerequisites

Both options need:

- systemd with a user manager and unified cgroup v2;
- `/run/user/<uid>` owned by you, mode `0700`;
- root-owned `systemd-run`, `systemctl`, `sh`, `env`, `sleep`, `stat` and
  `findmnt` in `/usr/bin` or `/bin`;
- Git, a C toolchain, the repository Rust toolchain, `bubblewrap` and
  `ripgrep`;
- a supported Codex CLI at a trusted root-owned non-symlink path, or the
  `/etc/mars/trusted-codex` pin (see the quickstart
  [Codex runtime](../OPERATOR_QUICKSTART.md#codex-runtime) section);
- `MARS_CAM_AUTHORITY_SOCKET` and `CODEX_HOME` unset for that path.

`jq` is optional for reading reports. Sign in inside Linux with the provider's
supported login. Do not copy credentials from the Mac.

### Option A: local Linux VM

Use a new VM with a new name. Never reuse or delete a VM this procedure did not
create.

Choose exactly one provider. The two blocks are alternatives; never run both.
Run the chosen block step by step or save it as its own script (`exit 1` closes
an interactive shell). The record `$HOME/<name>.vm-record` states that this
runbook created the VM, when, with which provider, and its guest machine id and
initial listing. Cleanup uses only that record.

Lima, on the Mac:

```sh
provider=lima
stamp=$(date +%Y%m%d%H%M%S) || exit 1
name="mars-qual-$stamp"
existing=$(limactl list -q) || exit 1
printf '%s\n' "$existing" | grep -qx "$name"
test "$?" = 1 || exit 1
limactl start --name="$name" template://ubuntu-lts || exit 1
created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ) || exit 1
machine_id=$(limactl shell "$name" cat /etc/machine-id) || exit 1
test -n "$machine_id" || exit 1
printf '%s\n' 'created_by=mars-macos-interim-qualification-runbook' \
  "created_at=$created_at" "provider=$provider" "name=$name" \
  "machine_id=$machine_id" > "$HOME/$name.vm-record" || exit 1
limactl list "$name" >> "$HOME/$name.vm-record" || exit 1
limactl shell "$name"
```

OrbStack, on the Mac (only if Lima was not chosen):

```sh
provider=orbstack
stamp=$(date +%Y%m%d%H%M%S) || exit 1
name="mars-qual-$stamp"
existing=$(orb list) || exit 1
printf '%s\n' "$existing" | grep -qw "$name"
test "$?" = 1 || exit 1
orb create ubuntu "$name" || exit 1
created_at=$(date -u +%Y-%m-%dT%H:%M:%SZ) || exit 1
machine_id=$(orb -m "$name" cat /etc/machine-id) || exit 1
test -n "$machine_id" || exit 1
printf '%s\n' 'created_by=mars-macos-interim-qualification-runbook' \
  "created_at=$created_at" "provider=$provider" "name=$name" \
  "machine_id=$machine_id" > "$HOME/$name.vm-record" || exit 1
orb info "$name" >> "$HOME/$name.vm-record" || exit 1
orb -m "$name"
```

- Command and template spellings depend on the VM tool version; check its help.
  They are not verified by this repository.
- Clone into the guest's own filesystem. Do not put the checkout, state or
  runtime roots on a macOS share (`/Users`, `/mnt/mac`). Confirm with
  `findmnt -T "$repo"`.
- The VM is not a boundary protecting the Mac if the tool shares Mac files into
  the guest. Disable or limit shares where the tool allows it.
- Use `$(id -u)`; do not assume uid 1000 (Lima normally reuses the macOS uid).

### Inside the guest or Linux host

Run in Bash, in one login session, on a guest or host running no other MARS
work. Build MARS from a clean reviewed checkout
(`cargo build --locked --release --bin mars`), then set exact absolute paths:

```bash
set -u
umask 077
mars=/absolute/path/to/mars-checkout/target/release/mars
codex_executable=$(readlink -f /usr/bin/codex) || exit 1   # or the reviewed pin target
stamp=$(date +%Y%m%d%H%M%S) || exit 1
uid=$(id -u) || exit 1
run_id="mac-interim-$stamp"
base="$HOME/mars-qual/$run_id"                   # persistent evidence and state
rt="/run/user/$uid/$run_id"                      # transient runtime root
repo="$base/repo"
OUT="$base/evidence"
mkdir -p "$HOME/mars-qual" || exit 1
mkdir -m 700 "$base" "$base/state" "$OUT" "$rt" "$rt/runtime" || exit 1

git init "$repo" && printf '# scratch\n' > "$repo/README.md" &&
  git -C "$repo" add README.md && git -C "$repo" commit -m fixture || exit 1
printf '%s\n' 'Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.' > "$base/goal.md" || exit 1

cat > "$base/machine-global.json" <<EOF || exit 1
{"version":1,"state_root":"$base/state","roots":[{"id":"runtime","path":"$rt/runtime","protected_paths":[],"quarantine_grace_seconds":86400}]}
EOF
```

The fixture commit needs a configured Git identity; follow the guest's normal
Git and hook policy. The config shape is the one in the
[README](../../README.md); `state_root` is kept outside `/run` so a VM stop
does not erase it. Then check the binary, the admission and the host:

```bash
unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME MARS_SUPERVISE_WORKTREE_ROOT
checkout=/absolute/path/to/mars-checkout
"$mars" --version > "$OUT/mars-version.txt" || exit 1
"$mars" --help > "$OUT/mars-help.txt" || exit 1
awk '/^Commands:$/ {c=1; next} c && !/^  / {c=0} c && /^  [^ ]/ {f[$1]=1}
     END {exit !(f["plan"] && f["run"] && f["collect"])}' "$OUT/mars-help.txt" || exit 1
head_rev=$(git -C "$checkout" rev-parse HEAD) || exit 1
grep -q "source_revision.*$head_rev" "$OUT/mars-version.txt" || exit 1
grep -q 'source_state.*clean' "$OUT/mars-version.txt" || exit 1
sha256sum "$mars" "$codex_executable" > "$OUT/sha256.txt" || exit 1
"$codex_executable" --version > "$OUT/codex-version.txt" || exit 1
"$mars" machine-global status --config "$base/machine-global.json" --json \
  > "$OUT/machine-global-status.json" || exit 1
cgroup_fs=$(stat -fc %T /sys/fs/cgroup) || exit 1
test "$cgroup_fs" = cgroup2fs || exit 1
systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$repo" -- \
  "$mars" doctor --repo "$repo" --json > "$OUT/doctor.json" || exit 1
```

Stop before dispatch if any preflight line fails. Confirm the exact
`--version` field spelling against the reviewed build; a mismatch is a stop,
not a reason to drop the check.

Expected: exit 0 and no `FAIL` row. `WARN` rows such as `live_qualification`
remain and are not passes.

#### Containment observation

Units are named `mars-process-<pid>-<seq>.service`. Before the run this list
must be empty:

```bash
systemctl --user list-units 'mars-process-*' --all --no-legend --no-pager --plain || exit 1
```

In a second shell of the same guest, with the same `OUT`, sample the unit names
while the run is live (bounded to one hour):

```bash
test -d "$OUT" || exit 1
ticks=$(seq 3600) || exit 1
for i in $ticks; do
  test -e "$OUT/run.done" && break
  systemctl --user list-units 'mars-process-*' --all --no-legend --no-pager --plain \
    >> "$OUT/units-during.txt" ||
    echo observation-failed >> "$OUT/units-during.txt" || exit 1
  sleep 1
done
```

#### Qualification run and collection

Collection runs outside the scope:

```bash
status=$(git -C "$repo" status --porcelain) || exit 1
test -z "$status" || exit 1
git -C "$repo" rev-parse HEAD > "$OUT/source-commit.txt" || exit 1
timeout --signal=TERM 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- \
  "$mars" run --runtime codex --repo . --run-id "$run_id" \
    --from-goal "$base/goal.md" --only-runtime codex --runtime-bin "$codex_executable" \
    --machine-global-config "$base/machine-global.json" \
    --machine-global-runtime-root-id runtime --json > "$OUT/run.json"
run_rc=$?
# No early exit here: collection must run even after a failed run.
echo "$run_rc" > "$OUT/run.exit" || echo 'run.exit write failed' >&2
touch "$OUT/run.done" || echo 'run.done creation failed' >&2
"$mars" collect "$run_id" --repo "$repo" --json > "$OUT/collect.json"
collect_rc=$?
echo "$collect_rc" > "$OUT/collect.exit" || exit 1
test -e "$OUT/run.done" || exit 1
test -s "$OUT/run.exit" || exit 1
```

After the run, check only the exact unit names captured for this run. Keep the
persistent `mars-process-runner-slot-<slot>.lock` files: the runner releases but
does not delete them, so they are not residue. Never match `mars-process-*`
against the filesystem.

```bash
uid=$(id -u) || exit 1
listed=$(awk '{print $1}' "$OUT/units-during.txt") || exit 1
matched=$(printf '%s\n' "$listed" | grep -E '^mars-process-[0-9]+-[0-9]+\.service$') || exit 1
printf '%s\n' "$matched" | sort -u > "$OUT/unit-names.txt" || exit 1
test -s "$OUT/unit-names.txt" || exit 1
: > "$OUT/residue.txt" || exit 1
note() { printf '%s\n' "$*" >> "$OUT/residue.txt" || exit 1; }
while IFS= read -r u; do
  if got=$(systemctl --user list-units "$u" --all --no-legend --no-pager --plain); then
    test -z "$got" || note "unit $got"
  else note "observation-failed systemctl $u"; fi
  d="/run/user/$uid/${u%.service}"
  test ! -e "$d" || note "runtime $d"
  if got=$(find "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service" -type d -name "$u"); then
    test -z "$got" || note "cgroup $got"
  else note "observation-failed cgroup $u"; fi
  seen_self=0
  for p in /proc/[0-9]*; do
    test "$p" != "/proc/$$" || seen_self=1
    if ! owner=$(LC_ALL=C stat -c %u "$p" 2>&1); then
      case "$owner" in
        *'No such file or directory'*|*'No such process'*) ;;   # process exited
        *) note "observation-failed stat $p $u" ;;
      esac
      continue
    fi
    test "$owner" = "$uid" || continue
    if args=$(export LC_ALL=C; { tr '\0' ' ' < "$p/cmdline"; } 2>&1); then
      case "$args" in *"$u"*) note "process $p $u" ;; esac
    else
      case "$args" in
        *'No such file or directory'*|*'No such process'*) ;;   # process exited
        *) note "observation-failed cmdline $p $u" ;;
      esac
    fi
  done
  test "$seen_self" = 1 || note "observation-failed proc-listing $u"
done < "$OUT/unit-names.txt" || exit 1
```

The process check covers processes owned by the current effective user. A
process that exits during the scan is skipped; any other read error is recorded.
An empty `residue.txt` is a successful empty result; any `observation-failed`
line is an observation error, not a clean result, and keeps qualification open.

#### Verify the candidate

Verify the candidate in its managed child worktree. Supervisor acceptance does
not apply changes to the primary checkout. Take the accepted child's `agent_id`
and candidate binding from the collection output and supervisor report, find its
worktree, and set `wt` to that exact path:

```bash
git -C "$repo" worktree list --porcelain || exit 1
wt=/absolute/path/of/the/accepted/child/worktree
src=$(cat "$OUT/source-commit.txt") || exit 1
test -n "$src" || exit 1
primary_head=$(git -C "$repo" rev-parse HEAD) || exit 1
test "$primary_head" = "$src" || exit 1
primary_status=$(git -C "$repo" status --porcelain --untracked-files=no) || exit 1
test -z "$primary_status" || exit 1
changed=$(git -C "$wt" diff --name-only "$src") || exit 1
test "$changed" = README.md || exit 1
git -C "$wt" status --porcelain --untracked-files=all > "$OUT/candidate-status.txt" || exit 1
printf '# scratch\nHello from MARS\n' | cmp - "$wt/README.md" || exit 1
git -C "$wt" diff "$src" > "$OUT/candidate.diff" || exit 1
```

Inspect `candidate-status.txt`: any entry other than `README.md` (apart from
documented MARS runtime files) fails the check.

#### Acceptance

All are required:

- `run.exit` and `collect.exit` are 0.
- `run.json` (the printed cascade) has `follow_up_cascade_success: true`. That
  field is not in the durable report.
- `$repo/.mars/o2/runs/$run_id/reports/supervisor-final.json` has
  `success: true` and `accepted: true`, with review evidence.
- `units-during.txt` has no `observation-failed`, `unit-names.txt` is not empty
  and `residue.txt` is empty. Sampling can miss a short unit; record this as
  observed cleanup, not a proof of containment.
- The primary checkout's tracked content is unchanged from `source-commit.txt`,
  and the accepted candidate changes only `README.md`, appending exactly the
  requested line.
- No outstanding machine-global claim remains, and no run (original or
  follow-up) has missing or unresolved budget/provider reservation evidence
  (checked below).

A missing or failed observation leaves qualification open. Record: date, Mac
model, architecture, macOS version, VM tool and version, guest image, kernel,
systemd, run ids (including follow-up runs), exact command, exit statuses,
source and executable hashes, evidence location, acceptance decision, reviewer
identity, remaining unknowns and the selected account identity (no secrets).

#### Preserve evidence before any cleanup

Retain the complete private set on the originating guest or host: the whole
`$base`, including every `.mars/o2/runs/<id>` (including cascade/follow-up
runs), authenticated journals, command/result observations, schema bytes and
digest, native usage, path claims and candidate manifest, budget ledger,
containment and owned-process exit receipts, reservation state, the candidate
worktree and `$OUT`.

`$base` also holds secrets. Never copy it, or a plain archive of it, elsewhere:

- `$base/state`: machine-global durable state with claim and retention bearer
  tokens;
- `machine-global-retention-<id>.private.json`: private receipts holding a
  retention bearer token, written beside runtime logs under `$repo/.mars/`;
- repository authentication keys (`*.key`, for example under
  `$repo/.git/maco/state/`);
- leftover `.mars-secure-*.tmp` files, provider credentials and `CODEX_HOME`.

Check claims again after collection:

```bash
"$mars" machine-global status --config "$base/machine-global.json" --json \
  > "$OUT/machine-global-status-after.json" || exit 1
```

`machine-global status` reports machine-global claims and retention operations.
Neither establishes budget or provider reservation settlement. Those are local
to each run, so inspect the budget ledger and budget/provider reservation
evidence of the original run and every cascade/follow-up run under
`.mars/o2/runs/<id>`, and record the finding for each run id in
`$OUT/reservations.txt`. Missing, unreadable or unresolved reservation evidence
for any run keeps qualification open: do not declare success and do not delete
the VM. The ledger file layout is not specified here; confirm it against the
reviewed build.

Then build the credential-free export. It holds only the listed entries of
`$base`, minus the secret patterns. The block checks the member names, and scans
the archive for every token value found in the originals, without printing them:

```bash
archive="$HOME/mars-qual/$run_id.tar.gz"
tar -C "$base" -czf "$archive" \
  --exclude='machine-global-retention-*' --exclude='*.private.json' \
  --exclude='.mars-secure-*' --exclude='*.key' --exclude='*.key.*' \
  --exclude='auth.json' --exclude='codex-home' \
  evidence goal.md machine-global.json repo || exit 1
tar -tzf "$archive" > "$base/members.txt" || exit 1
test -s "$base/members.txt" || exit 1
grep -E '^(\./)?state(/|$)|(^|/)(machine-global-(retention|state)-|\.mars-secure-|auth\.json$|codex-home(/|$))|\.private\.json|\.key($|\.|/)' "$base/members.txt"
test "$?" = 1 || exit 1
find "$base/state" "$base/repo" -type f \( -name 'machine-global-state-v1.json' \
  -o -name 'machine-global-retention-*' -o -name '.mars-secure-*' \) \
  -exec cat {} + > "$base/secret-sources" || exit 1
grep -ohE '"token"[[:space:]]*:[[:space:]]*"[^"]+"' "$base/secret-sources" > "$base/token-fields"
test "$?" -le 1 || exit 1
sed -E 's/.*:[[:space:]]*"([^"]+)"$/\1/' "$base/token-fields" > "$base/token-values" || exit 1
gzip -dc "$archive" > "$base/scan.tar" || exit 1
grep -aqF -f "$base/token-values" "$base/scan.tar"
test "$?" = 1 || exit 1
sha256sum "$archive" > "$archive.sha256" || exit 1
```

The scan files stay in `$base`, outside the export. If any line fails, do not
copy the archive. Only after the whole block succeeds, copy the archive and
digest to a private location outside the guest (for example `limactl copy` or
`orb pull`) and verify the digest there. The export is still private; never
publish it. It omits the authentication key, so journal authentication can only
be rechecked against the originals. Keep `$base/state`, the private receipts and
keys on the originating guest or host until all audit and reservation checks are
resolved. For a failed or unresolved run, keep the guest or host and `$base`
intact; do not export credentials to make up for it.

#### Cleanup

Proceed only after the export is verified elsewhere. Set `name` to the recorded
VM name. First confirm that the live instance is the recorded one. For Lima:

```sh
record="$HOME/$name.vm-record"
grep -qx 'created_by=mars-macos-interim-qualification-runbook' "$record" || exit 1
grep -qx 'provider=lima' "$record" || exit 1
grep -qx "name=$name" "$record" || exit 1
live_id=$(limactl shell "$name" cat /etc/machine-id) || exit 1
test -n "$live_id" || exit 1
grep -qx "machine_id=$live_id" "$record" || exit 1
limactl list "$name" || exit 1
cat "$record" || exit 1
```

For OrbStack:

```sh
record="$HOME/$name.vm-record"
grep -qx 'created_by=mars-macos-interim-qualification-runbook' "$record" || exit 1
grep -qx 'provider=orbstack' "$record" || exit 1
grep -qx "name=$name" "$record" || exit 1
live_id=$(orb -m "$name" cat /etc/machine-id) || exit 1
test -n "$live_id" || exit 1
grep -qx "machine_id=$live_id" "$record" || exit 1
orb info "$name" || exit 1
cat "$record" || exit 1
```

Compare the live listing with the recorded one; run state may differ, identity
fields must not. On any failure or mismatch, neither stop nor delete the VM.
Otherwise stop it with the recorded provider (`limactl stop "$name"` or
`orb stop "$name"`). Delete it (`limactl delete "$name"` or
`orb delete "$name"`) only if no retained state is needed and every original and
follow-up run's reservation evidence was inspected and found resolved. Retain
failed or unresolved runs, their guest and `$base`. When in doubt, keep it.

### Option B: remote Linux host over SSH

Use a Linux host you already trust, with no other MARS work running during the
qualification. `ssh user@host`, then do the
[inside the guest or Linux host](#inside-the-guest-or-linux-host) steps there
(both shells on that host), with the same acceptance, evidence preservation and
record list, replacing the Mac VM fields with host identity. Keep strict
host-key checking. Do not delete or reset anything on the host beyond this run's
`$base` and `$rt`, and only after the credential-free export is verified
elsewhere and all audit and reservation checks are resolved.

`systemd-run --user` needs a working user bus (normally `XDG_RUNTIME_DIR`).
Doctor separately checks that `/run/user/<euid>` is owner-private and that the
user cgroup is delegated. For a run that must outlive the SSH session, the host
administrator needs to arrange lingering; this is unverified here.

Separately, a qualified Linux coordinator can place a bounded assignment on a
second Linux host with `--ssh-trust`. That executor is candidate-only and not
qualified. See [Supervised SSH qualification](supervised-ssh.md). A native macOS
coordinator rejects the option.

## What is prepared and what is qualified

State as of 2026-12-14:

| Item | State |
| --- | --- |
| Darwin build, doctor, pre-spawn refusal | Configured in `macos-latest` CI; counts only when it passes on the submitted revision |
| Trusted tool and state primitives | Unit tests configured for `macos-latest` (same condition); no physical-Mac account evidence |
| VM and SSH runbooks | Documented, not executed |
| Linux guest containment on a Mac (arm64 or x86_64) | Open |
| Supervised SSH executor | Candidate-only, not qualified |
| Native Darwin writable containment | Refused; open (later work) |

On Apple Silicon the guest is `aarch64-linux`. The flake lists that system, but
no live MARS containment run on it is recorded here. Distribution restrictions
on unprivileged user namespaces may block `bubblewrap` in some guests; record
the refusal and do not weaken guest security settings to pass.

## Evidence required for native support

- The `macos-latest` CI leg compiles all targets and test executables. It then
  runs the native doctor and CLI report tests, the pre-spawn refusal tests for
  writable commands and Git/publication, and selected trusted-tool, state-file
  and machine-global tests. The workflow must pass on the submitted revision for
  these results to count.
- A reviewed Darwin backend must limit filesystem and other side effects to
  the authorized scope and prove the full descendant tree is gone after
  completion, cancellation, timeout, or supervisor loss. Process-group cleanup
  alone provides neither guarantee. A sandbox profile alone provides no
  descendant-lifetime proof.
- The isolated writer and Git paths need reviewed equivalents for Linux's
  descriptor-relative, mount-confined lookup and pinned file identity checks.
  The Darwin state-file and machine-global primitives cover only their own
  operations. Native qualification also needs evidence for mount boundaries,
  atomic identity-checked updates, and isolated Git and `gh` process execution.
- On a physical Mac, record the OS, architecture, MARS revision, exact runtime
  and account, containment evidence, reviewed worktree integrity, and a normal
  task that passes the review and merge gates. This qualification remains open.

GitHub describes the environment and architecture behind `macos-latest` in
its [hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#supported-runners-and-hardware-resources).
