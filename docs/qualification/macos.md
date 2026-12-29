# macOS host qualification

Native macOS supports building MARS and running read-only host diagnostics.
Required containment refuses before spawning the target. Isolated Git commands
and Git/`gh` publication contexts also refuse. The publication contexts check
admission before provisioning their private runtimes or loading credentials.
The [scripted Lima route](#scripted-lima-helpers) runs the Linux coordinator
behind the macOS CLI. Live Worker execution, review, and integration on this
route require the qualification evidence below.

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

The Linux environment owns live execution. Use the
[scripted Lima route](#scripted-lima-helpers) to submit from the Mac. The manual
VM and SSH procedures below qualify a Linux coordinator directly.

### Guest or host prerequisites

Both options need:

- systemd with a user manager and unified cgroup v2;
- `/run/user/<uid>` owned by you, mode `0700`;
- root-owned `systemd-run`, `systemctl`, `sh`, `env`, `sleep`, `stat` and
  `findmnt` in `/usr/bin` or `/bin`;
- Git, a C toolchain, the repository Rust toolchain, `bubblewrap` and
  `ripgrep`;
- `python3` (standard on Ubuntu LTS), used by the residue and export checks;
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
case "$existing" in *"$name"*) exit 1 ;; esac   # refuse a name already in use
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
case "$existing" in *"$name"*) exit 1 ;; esac   # refuse a name already in use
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
(`cargo build --locked --release --bin mars`).

The runtime root used below is under `/run/user/<uid>`. It is transient:
`pam_systemd` removes that directory on final logout when lingering is not
configured, and a VM stop or reboot discards `/run`. Retained output staging
and active retention operations can reference it, and `machine-global` rejects a
declared root whose identity changed, so it cannot be recreated. Until every
condition in [Release the runtime](#release-the-runtime) is met, keep the guest
or host running, keep a login session open, and keep `$base` and `$rt`. A closed
terminal or a dropped connection ends its session, so hold a second one open.

First start a child shell with `bash` inside the login session and run the
blocks there (in the second shell too). `exit 1` in a block then closes only
that child, not the login session. If it closes, start another child and assign
the variables you need again with the same values; do not rerun the setup block.
Then set exact absolute paths:

```bash
set -uo pipefail   # pipefail covers every later pipeline in this shell
umask 077 || exit 1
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
unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME MARS_SUPERVISE_WORKTREE_ROOT || exit 1
test -z "${MARS_CAM_AUTHORITY_SOCKET+x}${CODEX_HOME+x}${MARS_SUPERVISE_WORKTREE_ROOT+x}" || exit 1
command -v python3 > /dev/null || exit 1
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
before=$(systemctl --user list-units 'mars-process-*' --all --no-legend --no-pager --plain) || exit 1
test -z "$before" || exit 1
```

In a second shell of the same guest (a child `bash` again), set `OUT` to the
same value, then sample the unit names while the run is live (bounded to one
hour):

```bash
set -uo pipefail
test -d "$OUT" || exit 1
ticks=$(seq 3600) || exit 1
for i in $ticks; do
  test -e "$OUT/run.done" && break
  if ! systemctl --user list-units 'mars-process-*' --all --no-legend --no-pager --plain \
    >> "$OUT/units-during.txt"; then
    printf 'observation-failed systemctl\n' >> "$OUT/units-during.txt" ||
      { echo 'units-during write failed' >&2; exit 1; }
  fi
  sleep 1 || {
    printf 'observation-failed sleep\n' >> "$OUT/units-during.txt" ||
      { echo 'units-during write failed' >&2; exit 1; }
    break
  }
done
```

#### Qualification run and collection

Collection runs outside the scope:

```bash
status=$(git -C "$repo" status --porcelain) || exit 1
test -z "$status" || exit 1
git -C "$repo" rev-parse HEAD > "$OUT/source-commit.txt" || exit 1
# No early exit until collection has run; the `if` forms also hold under `set -e`.
write_err=0
if timeout --signal=TERM 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- \
  "$mars" run --runtime codex --repo . --run-id "$run_id" \
    --from-goal "$base/goal.md" --only-runtime codex --runtime-bin "$codex_executable" \
    --machine-global-config "$base/machine-global.json" \
    --machine-global-runtime-root-id runtime --json > "$OUT/run.json"; then
  run_rc=0
else
  run_rc=$?
fi
printf '%s\n' "$run_rc" > "$OUT/run.exit" || write_err=1
touch "$OUT/run.done" || write_err=1
if "$mars" collect "$run_id" --repo "$repo" --json > "$OUT/collect.json"; then
  collect_rc=0
else
  collect_rc=$?
fi
printf '%s\n' "$collect_rc" > "$OUT/collect.exit" || write_err=1
test "$write_err" = 0 || exit 1
```

After the run, check only the exact unit names captured for this run. Keep the
persistent `mars-process-runner-slot-<slot>.lock` files: the runner releases but
does not delete them, so they are not residue. Never match `mars-process-*`
against the filesystem.

```bash
python3 -I - "$OUT" <<'PY' || exit 1
import os
import re
import subprocess
import sys


def references_unit(cmdline, unit):
    """True if raw /proc cmdline bytes name the unit or its runtime directory."""
    if unit in cmdline.split(b"\x00"):
        return True
    stem = unit[: -len(b".service")]
    bounded = rb"(?:^|(?<=[/=\x00]))" + re.escape(stem) + rb"(?=[/\x00]|\Z)"
    return re.search(bounded, cmdline) is not None


def check_processes(unit, label, uid, note):
    seen_self = False
    try:
        entries = os.listdir("/proc")
    except OSError:
        entries = []
    for entry in entries:
        if not (entry.isascii() and entry.isdigit()):
            continue
        path = "/proc/" + entry
        try:
            if os.stat(path).st_uid != uid:
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue  # process exited
        except OSError:
            note(f"observation-failed stat {path} {label}")
            continue
        seen_self = seen_self or int(entry) == os.getpid()
        try:
            with open(path + "/cmdline", "rb") as stream:
                cmdline = stream.read()
        except (FileNotFoundError, ProcessLookupError):
            continue  # process exited
        except OSError:
            note(f"observation-failed cmdline {path} {label}")
            continue
        if references_unit(cmdline, unit):
            note(f"process {path} {label}")
    if not seen_self:
        note(f"observation-failed proc-listing {label}")


def check_unit(unit, uid, note):
    label = unit.decode("ascii")
    try:
        listed = subprocess.run(
            ["systemctl", "--user", "list-units", label, "--all",
             "--no-legend", "--no-pager", "--plain"],
            capture_output=True, timeout=60, check=True,
        ).stdout.strip()
        if listed:
            note("unit " + listed.decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError):
        note(f"observation-failed systemctl {label}")

    user_runtime = f"/run/user/{uid}"
    try:
        os.stat(user_runtime)
        try:
            os.lstat(f"{user_runtime}/{label[: -len('.service')]}")
            note(f"runtime {user_runtime}/{label[: -len('.service')]}")
        except FileNotFoundError:
            pass
    except OSError:
        note(f"observation-failed runtime {label}")

    tree = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"

    def walk_error(error):
        if not isinstance(error, FileNotFoundError) or error.filename == tree:
            note(f"observation-failed cgroup {label}")

    for root, directories, _ in os.walk(tree, onerror=walk_error):
        if label in directories:
            note(f"cgroup {root}/{label}")

    check_processes(unit, label, uid, note)


def main(out):
    results = os.path.join(out, "residue.txt")
    if os.path.lexists(results):
        os.remove(results)  # an interrupted check must not leave a clean-looking file
    with open(os.path.join(out, "units-during.txt"), "rb") as stream:
        rows = [line.split() for line in stream.read().splitlines()]
    units = sorted({
        row[0] for row in rows
        if row and re.fullmatch(rb"mars-process-[0-9]+-[0-9]+\.service", row[0])
    })
    if not units:
        sys.exit("no unit names were captured")
    with open(os.path.join(out, "unit-names.txt"), "wb") as stream:
        stream.write(b"".join(unit + b"\n" for unit in units))
    found = []
    for unit in units:
        check_unit(unit, os.geteuid(), found.append)
    with open(results, "w", encoding="utf-8", errors="backslashreplace") as stream:
        stream.write("".join(line + "\n" for line in found))
    print(f"checked {len(units)} unit(s); {len(found)} residue line(s)")


if __name__ == "__main__":
    main(sys.argv[1])
PY
```

The process check covers processes owned by the current effective user. It
compares whole arguments with the unit name, and also matches the unit's runtime
directory name bounded by `/`, `=` or an argument edge. A process that exits
during the scan is skipped; any other read error is recorded. An empty
`residue.txt` is a successful empty result. A missing file means the check did
not finish, and any `observation-failed` line is an observation error, not a
clean result; both keep qualification open.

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
cmp - "$wt/README.md" <<'EOF' || exit 1
# scratch
Hello from MARS
EOF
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
  and `residue.txt` exists and is empty. Sampling can miss a short unit; record this as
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
`$base`, minus the secret patterns. The verification step requires the durable
state file to pass strict schema and checksum validation and the reviewed
`mars machine-global status` to accept it against `machine-global.json` and the
live declared roots, without the file changing during that call. The live
status, the post-run status and every private receipt must agree with it, and no
`.mars-secure-*` entry may exist under `$base/state` or `$repo`. It reads the
secret values from the originals and scans every member name, link name and file
for them. A failure prints only a fixed code, never a path or value:

```bash
archive="$HOME/mars-qual/$run_id.tar.gz"
rm -f -- "$archive.sha256" || exit 1   # no digest may outlive a failed attempt
tar -C "$base" -czf "$archive" \
  --exclude='machine-global-state-*' --exclude='machine-global-retention-*' \
  --exclude='*.private.json' --exclude='.mars-secure-*' --exclude='*.key' \
  --exclude='*.key.*' --exclude='auth.json' --exclude='codex-home' \
  evidence goal.md machine-global.json repo || exit 1
python3 -I - "$base" "$OUT" "$archive" "$mars" "$base/machine-global.json" <<'PY' || exit 1
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from fnmatch import fnmatchcase

STATE_FILE = "machine-global-state-v1.json"
RECEIPTS = ("machine-global-retention-*", "*.private.json")
TEMPORARY = ".mars-secure-*"
RAW_SECRETS = ("*.key", "*.key.*", "auth.json")
FORBIDDEN = ("machine-global-state-*", "machine-global-retention-*", "*.private.json",
             ".mars-secure-*", "*.key", "*.key.*", "auth.json", "codex-home")
REQUIRED = {"goal.md", "machine-global.json", "evidence/run.exit",
            "evidence/collect.exit", "evidence/machine-global-status-after.json"}
TOKEN = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[A-Za-z0-9._-]+")
STATES = ("planned", "quarantined", "restored", "purged")


def fail(code):
    sys.stderr.write(f"export verification failed: {code}\n")
    raise SystemExit(1)


def require(condition, code):
    if not condition:
        fail(code)


def matches(name, patterns):
    return any(fnmatchcase(name, pattern) for pattern in patterns)


def read_regular(path):
    require(stat.S_ISREG(os.lstat(path).st_mode), "not-a-regular-file")
    with open(path, "rb") as stream:
        return stream.read()


def unique_object(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "duplicate-json-key")
    return value


def reject_constant(_):
    fail("non-standard-json-constant")


def parse_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def strict_json(path):
    return parse_json(read_regular(path))


# Each validator returns a copy in the field order of the Rust structs in
# crates/mars/src/machine_global.rs, so that the payload checksum can be recomputed.
def record(value, fields):
    require(type(value) is dict and set(value) == set(fields), "schema-fields")
    return {name: check(value[name]) for name, check in fields.items()}


def number(value):
    require(type(value) is int and 0 <= value < 2 ** 64, "schema-integer")
    return value


def positive(value):
    require(number(value) > 0, "schema-integer")
    return value


def text(value):
    require(type(value) is str and value != "", "schema-string")
    return value


def identifier(value):
    require(IDENTIFIER.fullmatch(text(value)) and value not in (".", ".."),
            "schema-identifier")
    return value


def bearer(value):
    require(TOKEN.fullmatch(text(value)), "schema-token")
    return value


def relative_path(value):
    require(all(part not in ("", ".", "..") for part in text(value).split("/"))
            and not any(c < " " or "\x7f" <= c <= "\x9f" for c in value),
            "schema-path")
    return value


def target_state(value):
    require(type(value) is str and value in STATES, "schema-target-state")
    return value


def sequence(value, check):
    require(type(value) is list and value, "schema-list")
    return [check(item) for item in value]


def mapping(value, check, order=None):
    require(type(value) is dict, "schema-map")
    return {key: check(value[key]) for key in sorted(value, key=order)}


def identity(value):
    return record(value, {"device": number, "file": number})


def coordinate(value):
    return record(value, {"root_id": identifier, "relative": relative_path})


def claim(value):
    return record(value, {
        "token": bearer, "owner": identifier,
        "targets": lambda v: sequence(v, coordinate)})


def target(value):
    return record(value, {
        "coordinate": coordinate, "quarantine_name": text,
        "cleanup_name": text, "identity": identity, "state": target_state})


def operation(value):
    checked = record(value, {
        "id": positive, "token": bearer, "owner": identifier,
        "created_at_epoch_seconds": number,
        "purge_after_epoch_seconds": number,
        "targets": lambda v: sequence(v, target)})
    # The resumable prefixes of validate_retention_phases in
    # crates/mars/src/machine_global.rs; an interrupted "planned" target is also refused.
    codes = {"quarantined": "q", "restored": "r", "purged": "p", "planned": "-"}
    phases = "".join(codes[item["state"]] for item in checked["targets"])
    require(re.fullmatch(r"(?:r*|p*)q*", phases), "target-state-order")
    return checked


def operation_order(key):
    require(re.fullmatch(r"[1-9][0-9]*", key), "operation-key")
    return int(key)


def payload(value):
    return record(value, {
        "config_fingerprint": text,
        "root_identities": lambda v: mapping(v, identity),
        "next_operation_id": positive,
        "claims": lambda v: mapping(v, claim),
        "retention_operations":
            lambda v: mapping(v, operation, operation_order)})


def stable_checksum(data):
    """Same digest as stable_checksum in crates/mars/src/safe_state.rs."""
    first, second, mask = 0xcbf29ce484222325, 0x84222325cbf29ce4, 2 ** 64 - 1
    for byte in data:
        first = ((first ^ byte) * 0x100000001b3) & mask
        second = ((second ^ (byte << 1)) * 0x9e3779b185ebca87) & mask
    return f"maco-v1-{first:016x}{second:016x}-{len(data)}"


def durable_state(data):
    envelope = parse_json(data)
    require(type(envelope) is dict
            and set(envelope) == {"version", "checksum", "payload"}
            and type(envelope["version"]) is int and envelope["version"] == 1,
            "state-envelope")
    checksum = text(envelope["checksum"])
    state = payload(envelope["payload"])
    canonical_bytes = json.dumps(
        state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    require(hmac.compare_digest(stable_checksum(canonical_bytes).encode("ascii"),
                                checksum.encode("utf-8")), "state-checksum")
    for key, item in state["claims"].items():
        require(item["token"] == key, "claim-key-mismatch")
    for key, item in state["retention_operations"].items():
        require(str(item["id"]) == key, "operation-key-mismatch")
        require(item["id"] < state["next_operation_id"], "operation-counter")
    return state


def check_receipt(name, document, operations):
    receipt = operation(document)
    require(name == f"machine-global-retention-{receipt['id']}.private.json",
            "receipt-name")
    durable = operations.get(str(receipt["id"]))
    require(durable is not None, "receipt-unknown-operation")
    require(hmac.compare_digest(receipt["token"], durable["token"]),
            "receipt-token")
    for field in ("owner", "created_at_epoch_seconds",
                  "purge_after_epoch_seconds"):
        require(receipt[field] == durable[field], "receipt-immutable-field")
    require(len(receipt["targets"]) == len(durable["targets"]),
            "receipt-immutable-field")
    for before, after in zip(receipt["targets"], durable["targets"]):
        for field in ("coordinate", "quarantine_name", "cleanup_name",
                      "identity"):
            require(before[field] == after[field], "receipt-immutable-field")
        # A receipt is written once, after quarantine; only restore or purge
        # may change the durable state afterwards.
        require(before["state"] == "quarantined" and after["state"] != "planned",
                "receipt-transition")


def canonical(items):
    return sorted(json.dumps(item, sort_keys=True) for item in items)


def live_status(mars, config, state_path, state_bytes):
    """Let Rust validate the state file, which must not change meanwhile."""
    try:
        result = subprocess.run(
            [mars, "machine-global", "status", "--config", config, "--json"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=False)
    except OSError:
        fail("rust-state-invalid")
    require(result.returncode == 0, "rust-state-invalid")
    require(hmac.compare_digest(
        hashlib.sha256(read_regular(state_path)).hexdigest(),
        hashlib.sha256(state_bytes).hexdigest()), "state-changed-during-verify")
    return parse_json(result.stdout)


def verify(base, out, archive, mars, config):
    status = strict_json(os.path.join(out, "machine-global-status-after.json"))
    require(type(status) is dict
            and set(status) == {"claims", "retention_operations"}
            and all(type(value) is list for value in status.values()),
            "status-shape")
    state_dir = os.path.join(base, "state")
    cfg = strict_json(config)
    require(type(cfg) is dict and type(cfg.get("state_root")) is str
            and os.path.samefile(cfg["state_root"], state_dir),
            "config-state-root-mismatch")
    state_path = os.path.join(state_dir, STATE_FILE)
    # Required before the call: Rust reports a missing state file as empty.
    state_bytes = read_regular(state_path)
    state = durable_state(state_bytes)
    require(live_status(mars, config, state_path, state_bytes) == status,
            "status-drift")
    claims = state["claims"]
    operations = state["retention_operations"]
    require(canonical(status["claims"]) == canonical(
        {"owner": c["owner"], "targets": c["targets"]} for c in claims.values()),
        "status-claims-differ")
    require(canonical(status["retention_operations"]) == canonical(
        {k: v for k, v in o.items() if k != "token"} for o in operations.values()),
        "status-retention-differs")

    # Every receipt must match a durable operation, so these are all tokens.
    # The set is empty only for a verified state without claims or operations.
    tokens = set(claims) | {o["token"] for o in operations.values()}
    raw = set()

    def walk_error(_):
        fail("unreadable-directory")

    for top in ("state", "repo"):
        for root, directories, files in os.walk(
                os.path.join(base, top), topdown=True, onerror=walk_error,
                followlinks=False):
            entries = directories + files
            require(not any(fnmatchcase(n, TEMPORARY) for n in entries),
                    "leftover-temporary-entry")
            for name in entries:
                if not matches(name, (STATE_FILE,) + RECEIPTS + RAW_SECRETS):
                    continue
                path = os.path.join(root, name)
                if stat.S_ISDIR(os.lstat(path).st_mode):
                    continue  # its contents are visited by the walk
                if name == STATE_FILE:
                    require(path == state_path, "stray-state-file")
                elif matches(name, RECEIPTS):
                    check_receipt(name, strict_json(path), operations)
                else:
                    data = read_regular(path)
                    raw.update((data, data.strip()))
                    if not matches(name, ("*.key", "*.key.*")):
                        raw.update(re.findall(rb"[0-9a-f]{64}", data))
                        raw.update(re.findall(
                            rb'(?i)"[a-z0-9_]*(?:token|secret|api_key)"'
                            rb'\s*:\s*"((?:\\.|[^"\\])+)"', data))

    secrets = {token.encode("ascii") for token in tokens} | raw
    secrets.discard(b"")

    def scan(data):
        require(not any(secret in data for secret in secrets),
                "secret-in-archive")

    names = set()
    with tarfile.open(archive, "r:gz", encoding="utf-8") as bundle:
        members = bundle.getmembers()
        require(members, "empty-archive")
        for member in members:
            for label in (member.name, member.linkname):
                scan(label.encode("utf-8", "surrogateescape"))
            parts = [part for part in member.name.split("/") if part not in ("", ".")]
            require(parts and parts[0] != "state" and ".." not in parts
                    and not any(matches(part, FORBIDDEN) for part in parts),
                    "forbidden-archive-member")
            names.add("/".join(parts))
            if member.isfile():
                scan(bundle.extractfile(member).read())
            else:
                require(member.isdir() or member.issym() or member.islnk(),
                        "unexpected-member-type")
    require(REQUIRED <= names and any(n.startswith("repo/") for n in names),
            "missing-archive-member")
    print(f"export verified: {len(names)} members, {len(secrets)} secret values")


def main(arguments):
    try:
        verify(*arguments)
    except Exception:  # exception text can hold a path or a secret
        fail("unexpected-error")


if __name__ == "__main__":
    main(sys.argv[1:])
PY
sha256sum "$archive" > "$archive.sha256" || exit 1
```

A missing, malformed or checksum-mismatched durable state file fails the check:
a run that used `--machine-global-config` is never treated as an empty one. So
does a state that `mars` rejects, for example for another configuration or root
identity. Multi-target operations must be restored or purged in target order. A
receipt must name a durable operation and match its token and immutable
fields; only a later restore or purge may differ. The scan reads raw
member bytes; it does not decompress Git objects or other compressed content.
`$base/state`, private receipts, keys and any scan output stay outside the
export. If any line fails, do not copy the archive. Only after the whole block
succeeds, copy the archive and digest to a private location outside the guest
(for example `limactl copy` or `orb pull`) and verify the digest there. The
export is still private; never publish it. It omits the authentication key, so
journal authentication can only be rechecked against the originals. Keep
`$base/state`, the private receipts and keys on the originating guest or host
until all audit and reservation checks are resolved. For a failed or unresolved
run, keep the guest or host and `$base` intact; do not export credentials to
make up for it.

#### Release the runtime

Copying the export does not release the originals. Do not stop the VM
(`limactl stop` or `orb stop`), shut down or reboot the Mac or host, close the
final login session, or delete `$base`, `$rt` or the VM until all of these are
verified and resolved:

1. The export archive is verified outside the guest or host.
2. The live instance's provenance and identity are verified: the recorded VM
   checks under [Cleanup](#cleanup), or the recorded host identity for Option B.
3. `machine-global status` shows no outstanding claim and no unresolved
   retention operation that still relies on `$rt/runtime` or `$base/state`. A
   target that is `planned` or `quarantined` is unresolved. Before treating a
   `restored` target as resolved, confirm nothing still needed exists only
   under `$rt`.
4. The budget and provider reservation evidence of every original and
   follow-up run is inspected and resolved, and all audit checks are complete.

A successful run can also leave quarantined output staging. With the
`quarantine_grace_seconds` of 86400 set above, purge is refused for 24 hours, so
plan to keep the environment and login session alive at least that long. See the
[README](../../README.md) for `machine-global retention` restore and purge. A
purge token is a secret: keep it out of evidence and logs. After any restore or
purge, capture the status again and rebuild and re-verify the export.

For a failed or unresolved run, or any active retention or quarantine that
references `$rt/runtime`, keep the guest or host running and keep the login
session alive, so that both `$base` and `$rt` stay intact and recoverable.

#### Cleanup

Proceed only after the export is verified elsewhere. Set `name` to the recorded
VM name. First confirm that the live instance is the recorded one; these checks
only read, and on their own do not permit a stop. For Lima:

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
Stop it with the recorded provider (`limactl stop "$name"` or
`orb stop "$name"`), or close its final login session, only after every
condition in [Release the runtime](#release-the-runtime) is met. A stop discards
`/run`, including `$rt/runtime`. Delete it (`limactl delete "$name"` or
`orb delete "$name"`) only after the same conditions are met and no retained
state is needed. For a failed or unresolved run, keep the guest running, its
login session open, and `$base` and `$rt` intact. When in doubt, keep it
running.

### Option B: remote Linux host over SSH

Use a Linux host you already trust, with no other MARS work running during the
qualification. `ssh user@host`, then do the
[inside the guest or Linux host](#inside-the-guest-or-linux-host) steps there
(both shells on that host), with the same acceptance, evidence preservation and
record list, replacing the Mac VM fields with host identity. Keep strict
host-key checking. Do not delete or reset anything on the host beyond this run's
`$base` and `$rt`.

`$rt` is transient here too. Do not end the final SSH session, stop or reboot
the host, or delete `$base` or `$rt` until every condition in
[Release the runtime](#release-the-runtime) is met: the export verified
elsewhere, the host identity confirmed, no claim or unresolved retention
operation left, and all reservation and audit checks resolved. A dropped
connection ends its session, so for an unresolved run keep another login session
open.

`systemd-run --user` needs a working user bus (normally `XDG_RUNTIME_DIR`).
Doctor separately checks that `/run/user/<euid>` is owner-private and that the
user cgroup is delegated. For a run that must outlive the SSH session, the host
administrator needs to arrange lingering; this is unverified here.

Separately, a qualified Linux coordinator can place a bounded assignment on a
second Linux host with `--ssh-trust`. That executor is candidate-only and not
qualified. See [Supervised SSH qualification](supervised-ssh.md). A native macOS
coordinator rejects the option.

### Scripted Lima helpers

For standalone macOS users who want a repeatable Lima Linux setup without running
every shell step by hand, this repository provides two stdlib-only Python 3.9+
helpers mirroring the Windows WSL2 scripts (`scripts/wsl/mars-wsl-bootstrap.py` and
`scripts/wsl/mars-wsl-run.py`):

- `python3 scripts/macos/mars-macos-setup.py --plan|--check|--apply [--vm mars-runtime]`
  generates an isolated Lima VM config (`mounts: []`, `ssh.forwardAgent: false`),
  defaulting to `mars-runtime` (and automatically reusing an existing `mars-linux` VM when `mars-runtime` is absent, unless `--vm` or `MARS_LIMA_VM` is set),
  records ownership in `$HOME/<vm>.vm-record` with `created_by=mars-macos-setup`,
  enables non-root systemd user lingering, installs Linux prerequisites, verifies
  guest-local persistent filesystems (`ext4`/`xfs`/`btrfs`), builds a
  source-revision-bound `mars` binary using the committed `rust-toolchain.toml`
  channel, and records a `(boot_id, device, inode)` runtime-root identity sidecar.
  The guest release build uses one Cargo job and optimization level 1 to bound
  compilation memory on the default VM.
  Apply assumes the guest user already has passwordless sudo. It pins the
  toolchain version reported by rustup in the root-owned `/opt/rust/toolchains`
  tree. The publication step shown by `--plan` links `cargo`, `rustc`, `rustdoc`,
  `rustfmt`, `cargo-fmt`, `clippy-driver`, and `cargo-clippy` in the dedicated
  root-owned `/opt/rust/bin` directory. A `--no-build` apply still runs
  `rustup toolchain install` when guest MARS matches the source revision. This
  can require network access if the pinned toolchain or the `clippy` or
  `rustfmt` components are missing from the guest cache.
- `python3 scripts/macos/mars-macos-run.py --plan|--execute [--vm mars-runtime] --repo <guest-repo> -- <mars-args...>`
  validates guest isolation, resolved mount boundaries and path separation,
  symmetric two-manager unit clearance, and guest `mars` build identity before
  launching `mars` inside a delegated `systemd-run --user --scope` unit. When
  `/opt/rust/bin` is present and passes the guest ownership and permissions
  check, the launcher merges it into `MARS_WORKER_PATH_APPEND` for Workers and
  executable probes and adds `/opt/rust` to the Workers' read-only roots for
  access to the sysroot and its libraries. An unsafe publication directory
  blocks launch. Child `mars-process-*.service` containment remains owned by
  MARS's Linux `process_runner`.

For offline Rust Workers (#1226), run `cargo vendor --locked /absolute/path/vendor`
in the project. Add `--publish-cargo-vendor /absolute/path/vendor` to setup
`--plan` and then `--apply`. Setup rejects symlinks and credential files and
publishes the crates and an offline `config.toml` under `/opt/rust/cargo`.

The launcher automatically selects a valid publication unless you set
`MARS_WORKER_CARGO_HOME` explicitly. An empty value disables selection.
An absent publication leaves the default unchanged. An unsafe one blocks launch.
For a custom guest path, use one canonical, root-owned directory outside home
directories, with a root-owned regular `config.toml`, neither writable by group
or others, and no Cargo credentials. Workers get the directory read-only as
`CARGO_HOME` and `CARGO_NET_OFFLINE=true`. Build output stays in Cargo's usual
target directory. Run `cargo test --locked --offline` inside the Worker.

On 2026-12-26, a contained Codex Worker on clean `mars 0.4.0` at `e10a31a6`
compiled and passed `cargo test --lib` using the published Rust `1.94.1`
toolchain under `ProtectHome=tmpfs` (#1225). The run exited `0` in `2m0s`,
was accepted and publishable, and left zero residual `mars-*` units.
See the [contained Rust run receipt](live-runtime-evidence.md#contained-rust-worker-toolchain-publication-1225).

Run setup from a clean, committed MARS source checkout. Build or install the
macOS binary from the same revision.

```sh
python3 scripts/macos/mars-macos-setup.py --plan
python3 scripts/macos/mars-macos-setup.py --apply --mars-source .
mars doctor --repo /path/to/project --json
```

Use a Linux-authenticated Codex account for the scripted route. Automatic
intake requires a complete guest CAM selection with observed model and effort
metadata. An explicit Codex runtime uses the guest's normal Codex
authentication policy. From a committed project checkout, use a narrow goal
with a verifiable edit.

```sh
cd /path/to/project
mars plan --from-goal /path/to/operator/goal.md --json
mars run --from-goal /path/to/operator/goal.md --run-id scoped-goal --json
mars -- 'Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.'
```

For automatic routing, the goal should give each work item a repository path
or a resolvable symbol. The plan output identifies uncovered fragments and
degraded planning. For a literal append, the wording above supplies a
deterministic single-file verification contract.

The bridge materializes the host's committed `HEAD` as a shallow checkout on
guest ext4. Dirty files, the host index, ignored files, and ancestor history
stay on the Mac. Gitlinks and Git LFS pointers remain as committed. Explicit
input files, including the positional file for `mars plan`, may use absolute
host paths. Inputs must be regular files up to 16 MiB with no symlinks or hard
links. The committed object set has a 512 MiB uncompressed limit. The
bridge carries only the repository-local Git author name and email into
the candidate. Configure both locally before submitting writable changes.

Record the session ID the bridge prints. Use it from the same host checkout
to inspect the retained Linux run and its review evidence.

```sh
MARS_LIMA_SESSION=<session-id> mars status scoped-goal --json
MARS_LIMA_SESSION=<session-id> mars collect scoped-goal --json
```

Treat guest worktrees as candidates for review. The host checkout receives
changes only through a separate reviewed integration. Keep the guest session
while any candidate, claim, or retention operation still depends on it.
The delegated guest supervisor watches the host channel. On disconnect or
heartbeat loss it terminates the command, and systemd releases the unit's
process group. Runs that can retain runtime state keep the guest running for
review and release.

For a Desktop-managed local account, request an account-bound metadata check
over the Lima channel. Select the provider's account in MARS Desktop first.

```sh
MARS_LIMA_CAM_PROVIDER=claude-code MARS_LIMA_CAM_NETWORK_PROFILE=egress \
  mars doctor --repo /path/to/project --json
```

The `lima_cam` observation reports the provider, a binding digest, selection
revision and the catalog digest when available. `doctor` observes the catalog
once and checks the metadata channel. For Claude it also reports
`host_broker_state` (host sign-in custody: `host-ready`,
`host-sign-in-required`, `catalog-unobserved` or `offline`), the relay
deadline and whether the guest resolves exactly one private IPv4
`host.lima.internal` relay route. `vm_execution_ready` is true only when all
three hold. `doctor` opens no relay listener and issues no capability, and it
never reports account identifiers, paths or tokens. Execution separately checks
the relay at admission and again before releasing a child.

To run from the host Claude account, select a complete managed Claude OAuth
vendor home with a current CAM model and effort observation. Install the
reviewed managed Claude executable in the guest. Lima must provide a private
IPv4 route to the Mac's loopback listener through `host.lima.internal`.

```sh
MARS_LIMA_CAM_PROVIDER=claude-code MARS_LIMA_CAM_NETWORK_PROFILE=egress \
  mars run --from-goal /path/to/operator/goal.md --run-id scoped-goal --json
```

The guest uses the selected host catalog in normal intake. The run's selection
evidence carries an account-observation digest and the verified host catalog
digest. The host holds the selected-use lease and forwards only admitted Claude
inference through a loopback listener. The provider access and refresh tokens
stay on the host. The relay holds the existing access token for at most one
hour and refuses expired or replaced material. An assignment must fit inside
that deadline. The relay leaves refresh to the host CAM lifecycle and carries
Claude Code's version header, capability header and native Messages query
through both hops. The relay also allows the single auxiliary model the host
catalog designates (an `overflow`-section entry with no thinking or effort
levels) even when it is not selectable, so the pinned native client can make
its tool-free auxiliary request; with no designated auxiliary model it admits
only selectable models and never a hardcoded slug. The guest broker checks the auxiliary request's
shape (including refusing tools); the host relay's model allowlist relies on
that guest check and does not independently enforce the auxiliary shape.
Primary model selection uses the observed catalog. [Claude Code gateway compatibility](https://code.claude.com/docs/en/llm-gateway-protocol#request-headers)

The guest supervisor receives a session capability in memory
over the same Lima channel that owns its lifetime. The guest child receives a
different synthetic grant in its private tmpfs config home.

Offline profiles, lost host selection, unavailable catalogs and unreachable
relays fail closed. `status`, `steer`, `feedback` and `collect` use the retained
session without opening a relay. Host-backed execution is scoped to a fresh
Claude run. For guest-local authentication with Codex and the other supported
providers, leave `MARS_LIMA_CAM_PROVIDER` unset.

#### Start host-brokered runs from MARS Desktop

MARS Desktop uses the same core relay for Lima workbench sessions. Select a
complete managed Claude Code OAuth account in the Desktop, connect a verified
Lima route in Sessions, enable the host broker option, and check host broker
readiness. Start is available only after the check reports `VM execution
ready`. The Start carries only the reviewed binding digest, and the Desktop
re-verifies the route, selection, custody and catalog before it opens a relay.

The guest workbench receives the relay packet for one fresh task or issue run.
It writes the packet to an exclusive `0600` file under `/run/user/<uid>`,
starts the unit with `StandardInput=file:` and `--lima-cam-run-stdin`, and
removes the file when `systemd-run` returns. The durable run state records only
that the run is host-brokered. Scoped issue plans, retries, re-audits and
planning answers on brokered runs are refused instead of using a guest login.
The Desktop keeps the relay until the run is terminal or the relay expires.
Quitting the Desktop stops its relays, so active brokered runs fail closed.
An optional `network_profile=` line in the Lima VM record is honoured. `none`
refuses the broker before any account access, and the default is Lima's
user-mode `egress` network.

Existing prepared guests need the updated workbench and guest `mars` before
brokered starts work. Repeat project setup after updating them.

#### Retire retained guest sessions and boot state conservatively

Fresh diagnostics and planning use temporary sessions and retire them after a
successful exit. Planning reads committed source from its guest checkout.
For a failed or interrupted preview, use the printed guest checkout path to
inspect it with `limactl shell` and a read-only command such as
`git --no-optional-locks -C <guest-checkout> status --short`.

Every new session first runs bounded guest hygiene (at most 32 removals per
invocation). Session creation and delegated guest commands hold a private
`0600` `flock` (`.lock`) inside the session directory; hygiene probes with a
non-blocking exclusive `flock` before pruning and skips any actively locked
session cleanly (so VM suspend or clock jumps never prune a live preview or
in-progress creation). It removes only unlocked entries older than 24 hours
that are either (a) preview sessions with an intact preview manifest, because
previews are never reopened, or (b) incomplete creations carrying a private
`.creating` marker, or with a missing or 0-byte `session.json` and no
`refs/heads/candidate` ref. It never removes a non-preview candidate session,
however old, nor a finished candidate repository whose `session.json` was lost.
Non-32-hex entries are silently skipped and kept untouched; 32-hex entries that
fail private-directory, ownership, mode, symlink, lock, or manifest validation
(or a candidate repository missing its manifest without `.creating`) are kept
untouched and reported, and any mid-way `rmtree` failure is reported as a
removal error to inspect rather than claimed kept. It also counts the remaining
guest sessions and their allocated bytes (a lower bound if the 100,000-entry
walk budget is reached). At 16 sessions or 4 GiB the bridge prints a notice on
stderr. Nothing is deleted on that basis. Pruning failures never block session
creation. There is no automatic age-based deletion of candidate sessions or
boot state. Keep retained
`~/mars-bridge-sessions/<session-id>/session.json`, its `repo` (including
candidate worktrees, staged inputs and `.mars` evidence), and any related state
until the owner has finished review, integration, collection and follow-up.
An exited command, a clean candidate, or an old timestamp alone does not prove
that a session can be retired.

Before retiring one exact session, verify the script-created VM's ownership
record and live machine ID, the session manifest's host-checkout binding, and
the directory's canonical guest-native path and ownership. Satisfy all four
[runtime release conditions](#release-the-runtime), verify that no bridge
invocation holds the VM lock, and check both user and system systemd managers
for outstanding MARS units. Preserve running, unresolved, retained, or
session-follow-up evidence. Obtain explicit owner approval for the enumerated
paths after checking protected-state policy. Archive any required candidate
and review evidence and verify it can be read back before removing only the
approved session directory. Do not prune the sessions root or other sessions
with a wildcard.

Reboot recovery retains previous `~/mars-state` or
`~/mars-state-boot-<boot-id>` directories and snapshots their config and runtime
identity under `~/mars-config/runtime-reprovision-*`. Match each prospective
retirement to those snapshots, retained sessions, claims, and retention
records; resolve dependencies through the supported review/release flow.
Compare against the live `~/mars-config/machine-global.json` and identity
sidecar. Never retire the currently configured state root, the live runtime,
or evidence still referenced by another session or recovery operation. A boot
ID change does not release old claims. If a binding, dependency, ownership, or
release proof is uncertain, keep the directory and its config/identity evidence
for operator recovery. Apply the same explicit-path approval and verified
archive procedure to obsolete boot-state directories and their evidence.

The focused argument-transport check runs a read-only Python probe through
`limactl shell` against an already-running guest; it does not start a VM:

```sh
MARS_TEST_LIMA_VM=mars-linux python3 -B -m unittest discover \
  -s scripts/tests -p test_mars_macos_setup.py -k limactl_shell
```

#### Tracked source transport measurements

Three fresh materializations on an Apple Silicon Mac running Lima 2.3.1 with
an arm64 Ubuntu ext4 guest used 256 tracked text files, a Rust test fixture,
and a 32 MiB ignored file. The comparison adds an rsync working-tree transfer
to the same Git snapshot, approximating the previous mirror's cold path.
Timings are medians. Repository sizes are apparent guest bytes before the
build. The tracked transport sent a 617,975-byte Git pack.

| Measurement | Tracked snapshot | Snapshot plus rsync |
| --- | ---: | ---: |
| Cold materialization | 0.299 s | 0.551 s |
| Guest repository size | 1,707,355 bytes | 35,261,787 bytes |
| `git status --porcelain` | 13 ms | 6 ms |
| `rg` over tracked fixture files | 10 ms | 6 ms |
| `rustc --test` fixture build | 167 ms | 177 ms |
| Fixture test binary | 3 ms | 3 ms |

Both checkouts used guest ext4. The scan and build timings are small and
sensitive to cache and concurrent activity. The VirtioFS lowerdir with an ext4
overlay is qualified separately in the next section.

#### 2026-12-25 VirtioFS lowerdir with ext4 overlay versus committed pack versus rsync mirror

Refs #1217. This is the measured comparison of the three ways to give a guest
a repository. The throwaway VM was created for the measurement and deleted
afterwards. `mars-linux` was not touched, and `$HOME` and the primary checkout
were never mounted.

**Environment.** Apple Silicon macOS host, macOS 27.3
(Darwin 27.3.0), Lima 2.3.1. The VM was `vmType: vz`, `mountType: virtiofs`,
2 CPUs, 4 GiB RAM, 20 GiB disk. It used the same arm64 Ubuntu 26.04 image as
`mars-linux` (kernel 7.0.0-44-generic, guest Git 2.53.0, rustc 1.93.1,
ripgrep 15.1.0, rsync 3.4.1; host Git 2.56.1). The only mount was a throwaway host copy of
tracked `docs/`, `schemas/`, `scripts/` and `examples/` from this repository
plus a fixture crate (256 text files and a Rust unit test). It was mounted at
`/mnt/lower-src` with `writable: false`, and it contained a committed Git
repository (403 tracked files, 42,885,120 host bytes). The host copy held
material that a committed-only transport must never expose: a dirty tracked
file, an untracked file, a `.env` secret, a 32 MiB ignored artifact, an absolute
symlink to `/etc/passwd`, and a dangling symlink to a host-only path.

**Approaches.**

- (a) Full rsync mirror: `rsync -a --delete` of the whole host tree, `.git`
  included, over the Lima SSH channel into guest ext4.
- (b) Committed-source pack session: the host runs `git pack-objects`
  (the same object set the bridge sends) and the production
  `guest_candidate.py create` protocol materializes
  `~/mars-bridge-sessions/<id>/repo` on guest ext4.
- (c) The host tree mounted read-only through VirtioFS as the `lowerdir` of an
  overlayfs whose `upperdir` and `workdir` are on guest ext4. Writes (copy-ups,
  whiteouts, build state) land in the ext4 upper layer.

**Method.** Warm figures are medians of 5 runs. Cold figures are the first run
after `sync; echo 3 > /proc/sys/vm/drop_caches` in the guest. The host page
cache stays warm, so cold numbers still understate a first read of a large
host tree. `cargo` ran offline with the target directory on guest ext4 for all
three; the compile writes the same build output regardless of source transport,
so build output is excluded from the footprint. Because the fixture is small,
the comparison shows the shape of each cost, not the absolute cost of a large
repository.

| Measurement | (a) rsync mirror | (b) committed pack session | (c) VirtioFS ro + ext4 overlay |
| --- | ---: | ---: | ---: |
| Guest footprint, apparent bytes | 40,505,176 | 6,638,892 | 157 (`Cargo.lock` that `cargo` wrote); lower is host-side |
| Guest footprint, allocated bytes | 43,859,968 (41.8 MiB) | 7,671,808 (7.3 MiB) | 8,192 (upper); 12,288 root-fs delta after mount |
| Guest root-fs `df` delta | 43,859,968 | 7,675,904 | 12,288 before use |
| Transport bytes | whole tree over SSH | 895,307-byte pack | none (live share) |
| Five sessions accumulated | 1 mirror (reused in place) | 38,363,136 (36.6 MiB) | 1 upper per mount |
| Setup, cold | 567.2 ms | 419.3 ms (pack + create) | 84.7 ms (mount) |
| Setup, warm | 86.2 ms unchanged; 87.8 ms with one changed file | 347.0 ms (new session each time) | 63.1 ms (remount) |
| `git status --porcelain` cold / warm | 52.2 / 17.4 ms | 45.4 / 17.5 ms | 149.0 / 80.0 ms |
| `git status -uall` cold / warm | 42.4 / 17.7 ms | 51.0 / 17.2 ms | 160.4 / 107.0 ms |
| File walk (`os.walk`) cold / warm | 15.2 / 1.6 ms | 3.2 / 0.3 ms | 64.1 / 39.1 ms |
| `lstat` sweep cold / warm | 23.9 / 2.9 ms | 5.4 / 0.9 ms | 111.7 / 43.0 ms |
| `rg --files` cold / warm | 7.3 / 3.4 ms | 8.4 / 3.3 ms | 16.9 / 7.7 ms |
| `rg` content scan cold / warm | 24.0 / 5.4 ms | 34.2 / 4.7 ms | 76.3 / 45.8 ms |
| `rustc --test` build cold / warm | 344.2 / 212.0 ms | 319.9 / 208.1 ms | 362.7 / 212.4 ms |
| Fixture test binary cold / warm | 6.3 / 0.7 ms | 6.3 / 0.8 ms | 6.2 / 1.0 ms |
| `cargo metadata --offline` cold / warm | 30.5 / 10.3 ms | 28.3 / 11.0 ms | 34.4 / 11.5 ms |
| `cargo test --offline` cold target cold / warm | 490.7 / 284.8 ms | 429.7 / 300.8 ms | 406.4 / 296.4 ms |
| Files the guest can see | 856 (full tree, `.git` included) | 414 (committed tree plus its Git objects) | 856 (full host tree) |

Reading the numbers:

- Guest disk. The mirror (a) is dominated by the 32 MiB ignored artifact. The
  pack session (b) costs 7.3 MiB here and 7.3 MiB again for every retained
  session, so unattended retention grows linearly; that is what the new bounded
  hygiene and the footprint notice address. The overlay (c) adds almost no guest
  disk, which is its one structural advantage. That advantage grows with
  repository size, because (b) scales with committed source (capped at 512 MiB per
  session) while (c) scales only with what the worker writes.
- Latency. Compile and test loops are indistinguishable at this size because
  the source files are a negligible part of compilation. Metadata-heavy loops
  are not: (c) is about 4.6x slower for warm `git status`, about 3x for a cold one,
  15x to 24x slower for a warm `lstat` sweep or file walk against the mirror, and more
  than 100x against the pack session's file walk, because every lookup crosses VirtioFS
  and overlayfs. Large repositories amplify that. (a) and (b) are equivalent
  within noise once set up.
- Setup. Overlay setup is the cheapest (tens of milliseconds) but it is a
  mount of a live host directory, not a snapshot. Pack setup is 0.35 to 0.42 s here and
  includes the host pack, the Lima SSH round trip, `git index-pack` and the checkout.

**Filesystem semantics, same Linux 7.0 guest.** The probes ran as the guest
user with `openat2`, `renameat2`, `O_TMPFILE` and `flock` through Python
`ctypes`, against the read-only VirtioFS lowerdir, the overlay, a plain ext4 copy and
a real pack session. `fstatfs` reports `fuseblk` for the VirtioFS mount,
`overlayfs` for the merged tree and `ext2/ext3` for guest ext4.

| Probe | VirtioFS (ro) | VirtioFS + ext4 overlay | native ext4 | pack session (ext4) |
| --- | --- | --- | --- | --- |
| `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)` on a regular file | OK | OK | OK | OK |
| `openat2(RESOLVE_BENEATH)` on `../outside` | `EXDEV` | `EXDEV` | `EXDEV` | `EXDEV` |
| `openat2(RESOLVE_BENEATH)` on an absolute-symlink escape | `EXDEV` | `EXDEV` | `EXDEV` | link absent (untracked) |
| `openat2(RESOLVE_NO_SYMLINKS)` on that symlink; `O_NOFOLLOW` | `ELOOP` | `ELOOP` | `ELOOP` | link absent |
| `openat2(RESOLVE_NO_XDEV)`, `RESOLVE_NO_MAGICLINKS` | OK / `ELOOP` | OK / `ELOOP` | OK / `ELOOP` | OK / `ELOOP` |
| `renameat2(RENAME_NOREPLACE)` to an absent name | `EROFS` | OK | OK | OK |
| `renameat2(RENAME_NOREPLACE)` onto an existing lower file or directory | `EROFS` | `EEXIST` | `EEXIST` | `EEXIST` |
| `renameat2(RENAME_EXCHANGE)` of two lower files | `EROFS` | OK | OK | OK |
| `renameat2(RENAME_EXCHANGE)` of two lower directories | `EROFS` | **`EXDEV`** | OK | OK |
| Plain `rename` of a lower directory | `EROFS` | **`EXDEV`** | OK | OK |
| `O_TMPFILE` + `linkat` in a lower-origin or new directory | `EROFS` | OK | OK | OK |
| `flock(LOCK_SH)` on a lower file; `flock(LOCK_EX)` on a new file | OK; n/a | OK; OK | OK; OK | OK; OK |

The kernel enforcement primitives behave the same on the overlay as on ext4 for
containment. The differences are a worker-visible limitation (renaming or
exchanging a directory that exists only in the lowerdir fails with `EXDEV`
unless `redirect_dir` is enabled, which this run did not qualify) and the
identity and ownership items below.

Other observations on the VirtioFS and overlay views:

- Identity. `st_dev` is not uniform inside one overlay mount: lower-origin
  regular files reported `st_dev` 61 while merged directories reported 57
  with synthetic inode numbers. A containment check that compares `(st_dev,
  st_ino)` of a directory against its children therefore cannot assume one
  device. `RESOLVE_NO_XDEV` still passed because the mount is one mount. Inode
  stability across remounts was not measured.
- Ownership. Apple VZ VirtioFS does not export host ownership. Each inode
  reports the credentials of the first guest process that looked it up, and the
  value then sticks: a fresh host file first inspected through `sudo` reported
  `0:0`, one first inspected by the user reported `501:1000`. A first run of the
  overlay benchmark made Git refuse the tree with "dubious ownership", which is
  consistent with this; the reported timings pass `-c safe.directory=*` for all
  three trees. The `0700` owner checks that MARS state and bridge sessions use
  cannot trust `st_uid` there. The bridge's guest script already refuses
  `fuseblk` and `overlayfs` for the sessions root, and the probes confirm
  that refusal is correct.
- Case. The host APFS volume is case-insensitive. A host file `CaseTest.txt`
  opened as `casetest.txt` in the guest through both VirtioFS and the overlay,
  while the ext4 upper layer accepted distinct `Alias.txt` and `alias.txt`. A
  returned patch containing such a pair cannot be applied on APFS.
- Coherence. VirtioFS is a live share. A host edit became visible in the guest
  immediately, which is a time-of-check hazard for anything that validated
  content earlier. Overlayfs does not support a lowerdir that changes while
  mounted. After the host rewrote a 12-byte file to 14 bytes, a read through the
  overlay returned the first 12 bytes of the new content, and after the host deleted a file the overlay
  still answered `stat` for it with its old size while its directory listing no
  longer showed it. A usable lowerdir must be an immutable snapshot.
- Visibility of host state, which decides the security trade-off. A direct
  VirtioFS mount of a working tree, with or without the overlay, exposed the
  `.env` secret (`SECRET_TOKEN=hunter2`), the uncommitted edit, the untracked
  file, the 32 MiB ignored artifact, the symlink targets and the host `.git`
  directory (hooks, config, every ref and the full object database). The rsync
  mirror exposed the same set. The pack session exposed none of them: no `.env`,
  untracked file, ignored artifact, host-only symlink or dirty edit, and its `.git`
  holds one shallow commit and no host config or hooks.

**Security trade-off.** Read-only VirtioFS keeps the guest from changing host
files, but it does nothing for confidentiality: a worker, and any tool or
repository content it runs, can read every file in the mounted directory,
including ignored credentials, other branches' objects and uncommitted work.
Mounting `$HOME`, or a primary checkout, is therefore never acceptable. The
only safe VirtioFS shape is a dedicated host staging directory that holds a
clean committed-only export (a `git archive` or a detached clean export of the
exact commit, not the working tree), mounted read-only and immutable for the
session's lifetime, with `.git` either absent or a separate sanitized copy.
That makes the host do the materialization the pack protocol already does, keeps
a live host-to-guest share channel open for the worker's lifetime, and adds the
VirtioFS and overlay quirks above (non-trustworthy ownership, `EXDEV` directory
renames, non-uniform `st_dev`, about 3x to over 100x metadata latency). In exchange, it saves
the 7.3 MiB per-session footprint measured here. The committed pack transport
gives the same confidentiality guarantee with a one-shot copy, no live host
channel and native ext4 semantics, so the guest's `safe_state`, `flock`,
`openat2` and `0700` checks work on the real filesystem that they were
designed for.

**Recommendation.** Keep the committed-source pack session as the default and
only supervised route (it already is: no code path performs an rsync mirror or
mounts a host directory). Retire the rsync mirror for good: it is the slowest
cold path, copies ignored artifacts and `.env`, and its guest footprint is 5.7x the
pack session's here. Complement the pack session with the bounded hygiene above so retained guest
disk is not unbounded. Treat VirtioFS plus overlay as a possible future option
only for repositories whose committed source approaches the 512 MiB snapshot cap, and
only behind a clean immutable committed-only staging view, an immutable snapshot
guarantee, a decision on `redirect_dir`, and a fresh qualification of identity
and ownership handling. It is not qualified by this measurement.

**Limits of this measurement.** One fixture of about 400 tracked files was
used, on one host, with a 2-CPU guest. Large-repository scaling is extrapolated,
not measured. `cargo` compiled a dependency-free fixture crate, not MARS.
The guest cold figures flush only the guest cache. The disk footprint counts the
source tree and sessions, not build output. A full supervised run was not
repeated on the throwaway VM because it holds no MARS binary or provider
login.

Scratch qualification on the same Mac verified an absolute staged goal,
Codex Worker spawn for a scoped goal file and a scoped bare instruction, and
process exit after closing the host channel. The probes used a guest scratch
binary and stopped before candidate acceptance.

#### 2026-12-24 physical Mac follow-up

- The arm64 macOS 27.3 host restarted `mars-linux` with Lima 2.3.1 after the
  setup script verified ownership and clearance in both systemd managers.
  The guest kernel reported a new boot ID. Setup rebound the runtime device
  and inode for that boot and retained the previous state root and its config
  and identity snapshot.
- An initial compile failure and a later kernel-confirmed out-of-memory kill
  left the previous executable installed. Both applies released their own
  provisioning markers after guest unit clearance. The setup build now uses
  one Cargo job and optimization level 1 for the 8 GiB guest.
- The next `mars-macos-setup.py --apply --mars-source <worktree>` completed
  with `built_and_installed`. The guest `/usr/local/bin/mars` and the macOS
  build printed identical clean `0.4.0` identities for `19bfb5887737`, and the
  setup check reported no active marker. The automatic bridge exposed a
  separate version-parser bug. It compared the CLI's `mars ` header with an
  internal identity string that omits the executable name. The regression
  test now uses the CLI-rendered version envelope.
- The live `limactl shell` argument regression passed after restart. It covers
  a Git author name and guest paths with spaces and shell metacharacters. A
  guest also reached a loopback-only host listener through the private Lima
  route. Synthetic Rust relay tests verified authentication, path and model
  restrictions, and revocation without calling the provider.
- On the installed pair, `mars-macos-run.py --execute` verified parity and
  supervised `lima-doc-qualification` in a guest scratch repository. Codex
  produced candidate `7b5c84cf3f6e`. Its sole change added `Hello from MARS`
  to `README.md`, and the diff validation passed. The run reached the
  candidate-review gate. The account exhausted its weekly allowance and the
  auditor launches were withheld, so the three review lenses recorded
  procedural failures. `collect` recovered the finalized report and the
  candidate remained available without changing the scratch checkout's
  branch tip. Successful candidate review remains to be verified with
  available reviewer capacity.
- This Mac had no Desktop CAM registry. Live host-backed Claude inference
  still needs a selected managed Claude OAuth account with observed model and
  effort metadata, followed by a fresh goal run through the relay on a
  matching host and guest build.

#### 2026-12-24 native CLI dispatch check for #1221

On the arm64 Mac (macOS 27.3, Lima 2.3.1), the native `mars` and the Linux
guest `mars` initially reported identical clean `0.4.0` build identities at
source commit `2ff97faebda9caa44055bc9321c7aaec8b7f66c6`. The final replay
reported `dd1cf6fc5f26e18445221015929b7dcdd200e013` on both binaries;
`dd1cf6fc` changes only documentation relative to `2ff97fae`. The saved
replay checked equality of host and guest `--version` output, including the
clean source identity, before dispatching either command.

The Linux binary was cross-compiled on the Mac with Rust 1.94.1 after guest
compilation ran out of memory. This is a known limitation of the 8 GiB guest:
one build job and release opt-level 1 did not prevent OOM, and a subsequent
opt-level 0 attempt was also killed with SIGKILL. The qualification fallback
used an `aarch64-unknown-linux-gnu` cross build with the guest-compatible
sysroot and native libraries, checked its ELF architecture and SHA-256 after
staging, and verified its clean source identity. This fallback is qualification
evidence, not an automatic setup fallback; normal guest builds may still need
more memory. The host binary and the fixture repository were in scratch
directories. The fixture had a repository-local Git identity and one tracked
file, `README.md`.

The bridge selected the guest wrapper through `MARS_LIMA_GUEST_BIN`, rather
than using the provisioned `/usr/local/bin/mars`. That wrapper executed the
matching scratch Linux binary with
a private, process-scoped home and the existing guest CAM data directory.
This kept Codex's managed account available while excluding other ambient CLI
logins from automatic selection. Default guest selection in exploratory runs
also selected Vibe and Antigravity.

| Host command | Observed guest dispatch |
| --- | --- |
| `mars run --from-goal "$absolute_goal_path"` | `assignment-001` launched Codex CLI 0.179.0 `app-server` in a delegated systemd user service. The absolute goal filename contained a space. |
| `mars -- "$scoped_instruction"` | `assignment-001` launched Codex CLI 0.179.0 `app-server` in a separate delegated systemd user service. |

Both instructions scoped writes to `README.md`. Each probe stopped after
observing the scoped Worker spawn record and live Codex process. Candidate
review and integration remain open.

#### 2026-12-24 scoped instruction replay for #1222

In the original run `o2-1798089303434-15095-0`, automatic selection dispatched
Vibe for the Worker. The command summary used the generic
`<codex-executable>` placeholder, but the Vibe invocation and its exit status
showed an expired Mistral sign-in before any edit. Its candidate patch was
empty. Planning treated `Scope: flake.nix only.` as ordinary prose. The
basename lookup picked up both copies of `flake.nix`, and test-path and symbol
matching added `tests/session_cli.rs` and `tests/tmux_backend.rs`.

The Vibe auditor's guardian exited 125 when it tried to inspect the archived
prompt under the hidden primary checkout. Vibe already received a private
copy as its `--prompt-file`. The profile now exposes that copy only. The
runner preserves a typed pre-start refusal when attachment rollback proves
the unit is empty and reaps the launcher, allowing the supervisor to release
the incoming and capture scratches. Automatic Vibe discovery requires a
fresh local OIDC access and ID token pair or a valid
`MARS_VIBE_CREDENTIAL_FILE`.

The replay used Lima 2.3.1 on arm64 macOS 27.3 and the 16 GiB, 80 GiB
`mars-linux` guest. The Nix-shell Mac build and the guest scratch build both
reported `mars 0.4.0`, clean revision
`b7b80f840e93f9d88d216de09146efedfa559e81`. The bridge used the scratch
Linux executable through `MARS_LIMA_GUEST_BIN`. The committed fixture included
a root `flake.nix`, a second `account-manager/flake.nix`, and both named
test files.

```sh
MARS_LIMA_VM=mars-linux MARS_LIMA_GUEST_BIN="$guest_mars" "$host_mars" -- \
  'Scope: flake.nix only. Add tmux on its own line immediately after git in the default devShell packages in flake.nix, so the tmux tests in tests/tmux_backend.rs and tests/session_cli.rs have the tool available. Make the one-line edit and run git diff --check.'
```

Run `o2-1798090497099-28698-0` assigned only `flake.nix`, with no semantic
claims, and froze Codex, Antigravity, and Claude Code as the available
runtimes. Pre-claim viability parked the edit because the request did not
supply a supported existing-file verification contract. It finalized before
creating a Worker or acquiring a path claim.

The second replay added a committed `README.md` to the fixture and used the
literal-append verification contract.

```sh
MARS_LIMA_VM=mars-linux MARS_LIMA_GUEST_BIN="$guest_mars" "$host_mars" -- \
  'Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.'
```

Run `o2-1798090574769-29984-0` passed pre-claim viability for `README.md`.
Automatic routing selected Antigravity for the Worker, which reported that
authentication was required and produced an empty patch. The first Codex
auditor exited zero with a verified-empty systemd user service and verified
side-effect confinement. The run finalized as rejected and released all
invocation scratches.

To isolate the Worker from ambient provider selection, the next replay used
`--only-runtime codex`. The Worker journal helper refused the initial
group-writable Cargo output before target launch. The run finalized with
verified-empty containment evidence and released its invocation scratches.
For the retry, the guest executable was a byte-identical scratch copy at
mode `0755`, with one hard link. The same goal text was supplied in an
absolute host goal file.

```sh
MARS_LIMA_VM=mars-linux MARS_LIMA_GUEST_BIN="$guest_mars" "$host_mars" run \
  --runtime codex --only-runtime codex --runtime-bin /usr/bin/codex \
  --from-goal "$goal_file" --run-id qualification-literal-codex-pinned --json
```

The Codex Worker completed `git diff --check` and produced a 231-byte
`reports/assignment-001.candidate.patch` that added exactly `Hello from MARS`
to `README.md`. The candidate manifest recorded `README.md` as both the
assigned path and the changed path. The patch SHA-256 was
`b9b3654732114a9784784ecc6fdafce00e22ccf3edbb70886685562794cd0b1a`.
The run finalized with the candidate retained and its invocation scratches
released.

The weekly Codex allowance was exhausted during Worker execution. The
supervisor withheld the parent auditor launch and recorded a reset at
2026-12-26 22:45:31 UTC. Evidence-only re-audit through the existing Claude
Code route also stopped at selection preflight because its selected CAM
account lacked usable model and effort metadata. Candidate acceptance
remains open. After the recorded reset, verify fresh Codex allowance and
run `mars re-audit qualification-literal-codex-pinned assignment-001` from
the same host fixture and retained Lima session with `--runtime codex`,
`--runtime-bin /usr/bin/codex`, and the reviewed guest machine-global
config and root ID. Verify the same candidate binding and a final accepted
report.

Delegated Linux regression checks verified the exited-guardian refusal,
attachment cancellation and timeout, Vibe OIDC freshness, and Vibe prompt
delivery. The prompt fixture used a synthetic executable and credential
and checked that the auditor could read the staged prompt while the archived
source stayed inaccessible. The original Linux test harness hit a pre-existing
borrow-check error in `src/supervise/remote_execution_tests.rs`. The guest
test copy recovered the placed runtime after mutating `metadata.ssh_hosts`
to compile the harness. This test-only workaround was confined to the
disposable guest source copy.

Limitations and release rules for script-created VMs:

- Scripted setup and offline unit tests alone do **not** establish live
  physical-Mac qualification; accepted live Lima qualification runs are
  recorded in the section above and in
  [live Linux runtime qualification evidence](live-runtime-evidence.md).
- When `MARS_MANAGED_EXECUTION=1` or `MARS_REQUIRE_ADMISSION_GATE=1` is set,
  `mars-macos-setup.py --apply` unconditionally fails closed and
  `mars-macos-run.py --execute` admits only verified low-load diagnostics.
- Script-created VMs (`created_by=mars-macos-setup`) are strictly separated from
  manual qualification runbook VMs (`created_by=mars-macos-interim-qualification-runbook`):
  neither workflow reuses or modifies the other's VM. Before stopping or deleting
  a script-created VM, satisfy all four conditions in
  [Release the runtime](#release-the-runtime) and verify ownership against
  `$HOME/<vm>.vm-record` with `created_by=mars-macos-setup`, `provider=lima`,
  `name=<vm>`, and live `/etc/machine-id`. After a guest reboot, re-run setup
  against the matching source. It checks both systemd managers and uses a fresh
  state binding for the recreated transient runtime. Previous state and its
  config and identity evidence are needed to resolve any retained claims.
  A stale active marker from an older setup requires operator recovery. Verify
  the recorded VM and the marker's process identity, then check both systemd
  managers for outstanding MARS units before moving the marker aside.
  Setup also retains its provisioning marker on failure when either manager
  has leftover units or clearance cannot be verified (including a query
  failure or timeout). A failed provisioning step releases its own marker only
  after fresh checks prove both managers clear; a retry never clears a
  pre-existing marker automatically.

## What is prepared and what is qualified

Qualification evidence as of 2026-12-26, with the P0 plan marked separately:

| Item | State |
| --- | --- |
| macOS P0 plan | Lima is the standard prerequisite. Desktop onboarding will install Lima and automatically provision `mars-runtime` with per-task systemd/cgroup v2 isolation and a host credential and proxy relay. Existing `mars-linux` VMs will remain discoverable and selectable with `--vm mars-linux`. |
| Darwin build, doctor, pre-spawn refusal | Configured in `macos-latest` CI; counts only when it passes on the submitted revision |
| Trusted tool and state primitives | Unit tests configured for `macos-latest` (same condition); no physical-Mac account evidence |
| Embedded Darwin VM Phase 5v-a through 5v-d host contracts, image firewall wiring, and Swift helper (`0.4.0`) | **Deferred beyond P0.** Host-side Rust contracts implemented (reproducible `mkfs.ext4` + `debugfs` image derivation with `nftables` + `/etc/mars/firewall.nft` + `/etc/mars/firewall-policy.json` + hardened `mars-guest-firewall.service`/`mars-guest-preflight.service`, isolated Ed25519 manifest signer, separated trust roots, monotonic revocation floor, `(dev, ino)` layout-bound launch plan, host-side `AF_VSOCK` frame codec/session tracker, 4 KiB sector-aligned ephemeral seed disk builder & destruction proof, six-class teardown + bounded freeze/thaw state machine, `Helper.swift` `seed_disk` + `max_freeze_secs` + transitional-state-safe stop + `SIGUSR1`/`SIGUSR2` pause/resume + `SIGPIPE`-safe scoped shredding). Still open: live guest `AF_VSOCK` agent daemon, guest seed-disk reader & dynamic `apple_nat` nftables loader, guest-side `GuestCgroupLimits` enforcement, host-side `AF_VSOCK` socket bridge in `Helper.swift`, and Phase 5v-e production Developer ID signing/notarization and signed physical Mac live VM qualification |
| Scripted Lima route (arm64 Mac) | **Qualified for Claude Code (`2.1.352`)** on `ba441f1a` (`2026-12-26`). `mars doctor` passed exit `0`; goal-driven run (`qual-macos-1222-r12`, Run 1) and bare-instruction dispatch (`o2-1798257566649-1599005-0`, Run 2) both finalized `succeeded` / `accepted` / `publishable`; 3-lens independent review accepted in both runs (`required_accepts: 3`, `validated_accepts: 3`, `rejected_lenses: 0`); candidate patches collected from macOS host; Run 1's candidate patch applied cleanly, `python3 -B -m unittest` passed `6/6` tests before and after `--no-ff` merge; host `.local-host-link` dangling symlink preserved untouched; zero residual `mars-*` systemd units after both runs. See receipt below. |
| Scripted Lima route (arm64 Mac), Antigravity CLI | **Qualified for managed writable `agy` `1.6.0`** on `5cc00010` (`2026-12-26`). `qual-agy-693-5cc0-r1` succeeded with an accepted, publishable `calc.py` candidate, complete usage accounting, 3/3 independent read-only auditor accepts, and zero residual `mars-*` units. See the [Antigravity CLI run receipt](live-runtime-evidence.md#antigravity-cli-managed-writable-qualification-693). Cursor managed writable qualification remains pending (#693). |
| Manual VM and SSH runbooks | Documented. Live evidence above covers scripted Lima. |
| Embedded Linux guest containment on a Mac (arm64 or x86_64) | **Optional future work outside P0 release gates.** Open (guest `AF_VSOCK` agent + seed reader + cgroup/firewall runtime enforcement, host vsock bridge, and Phase 5v-e live signed guest VM qualification + offline production release policy activation required) |
| Supervised SSH executor | Candidate-only, not qualified |
| Native Darwin writable containment | Refused (`MacOsHasNoReviewedProfile`; XNU lacks unprivileged aggregate ceilings and a race-free hold barrier) |

### Live macOS Lima end-to-end qualification receipt (2026-12-26)

Executed on `2026-12-26` against MARS `0.4.0` at commit `ba441f1a56aa022f1a34ef97f31006fa2eaa555c` (`source_state=clean`), with matching macOS arm64 host and Lima `mars-linux` guest (`/usr/local/bin/mars`) binaries and Claude Code CLI `2.1.352` at canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`.

**Guest OS:** Ubuntu 26.04.1 LTS (Resolute Raccoon), `aarch64`, Lima VM `mars-linux`.

**Defects resolved between `ab912249` and `ba441f1a` (Defects 10–13):**

- Defect 10a (`d544c24c`): `collect_native_stream_with_tools` now admits Claude Code `2.1.352` `system:status` and `system:thinking_tokens` telemetry without dropping session or compaction checks.
- Defect 10b (`f59af090`): Cumulative echoed input counters corroborated; `output_tokens_details.thinking_tokens <= output_tokens` validated in `update_output_usage`.
- Defect 11 (`f59af090`): `Bash` enabled in `CLAUDE_NATIVE_TOOLS`; `bind_worker_journal_append_operation` wired for writable Claude Workers inside strict `ExternalClaude` systemd confinement; `CLAUDE_READ_ONLY_TOOLS` kept strictly `["Read", "Glob", "Grep"]`.
- Defect 12 (`a123847f`): `ClaudeParentBroker` handles authenticated `POST /v1/messages/count_tokens` (and `?beta=true`) locally with HTTP `404` without forwarding; `AuditorReport` required keys/types clarified in `parent_review_auditor_cacheable_prefix`.
- Defect 13 (`42ebbede`, `ba441f1a`): Parallel `tool_use` turn accounting supported in `NativeCollector`; `WorkerReport` required top-level keys/types and `commands_run` rules clarified in `direct_terminal_worker_cacheable_prefix`.

**Run 1 — Goal-driven Depth-1 (`qual-macos-1222-r12`, bridge session `35c72ef876844e52bca8a43235636e48`):**

- Disposable repository: `src/math_utils.py`, `tests/test_math_utils.py`, `docs/notes.md`, `.gitignore`; host-only gitignored dangling symlink `.local-host-link -> /nonexistent-host-only-target`.
- `mars doctor --repo <repo> --json`: exit `0`; `mars run --from-goal <goal-1222.md> --repo <repo> --run-id qual-macos-1222-r12 --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --json`: exit `0` (`1m49s`); `MARS_LIMA_SESSION=35c72ef876844e52bca8a43235636e48 mars collect qual-macos-1222-r12 --repo <repo> --json`: exit `0`.
- Final report: `status: "succeeded"`, `run_lifecycle: "finalized"`, `success: true`, `accepted: true`, `rejected: false`, `publishable: true`, `usage_complete: true`, `environment_failures: []`, `files_changed: ["src/math_utils.py", "tests/test_math_utils.py"]`.
- Review: `decision: "accept"`, `required_accepts: 3`, `validated_accepts: 3`, `rejected_lenses: 0`, `procedural_failures: 0`.
- Token usage (`supervisor_aggregate`): `388,300` input / `7,992` output = `396,292` total (all `process_observed`); Worker (`claude-haiku-5-5` / `low`): `155,343` total; Auditors (`claude-sonnet-5-6` / `high`): `9,776` + `11,202` + `219,971` total.
- Candidate patch: `1,438` bytes, `sha256: 4b2e658a046949c7dfbd5359d2206461cb3a18c68ebba766d9a9bf7a5b81da6f`, `diff_oid: 8a4d38a1d97251b13bfed1c2c240d29217f10e79`, `candidate_tree: 4233e9683297ff0f9fef26e38b6f547fe87d10ab`.
- Optimizer: `selection_source: "automatic"`, `task_class: "localized_code_change"`, `risk: "low"`, `authority_role: "terminal_leaf"`, `verified_execution: true`, `parent_result: "accepted"`.
- Hygiene: `.local-host-link` preserved (`readlink -> /nonexistent-host-only-target`); `systemctl --user list-units 'mars-*'` showed `0 loaded units listed`; patch applied cleanly; `python3 -B -m unittest discover -s tests -v` passed `6/6` before and after `--no-ff` merge.

**Run 2 — Bare-instruction dispatch (`o2-1798257566649-1599005-0`, bridge session `96fdaa968c054e618b3a315baeef7a3e`):**

- Command: `mars -- --runtime claude-code 'Update docs/notes.md: append one final line that reads exactly "Verified on macOS Lima." Do not change any other file.'`; exit `0` (`1m52s`); `mars collect o2-1798257566649-1599005-0 --repo <repo> --json` exit `0`.
- Final report: `status: "succeeded"`, `run_lifecycle: "finalized"`, `success: true`, `accepted: true`, `rejected: false`, `publishable: true`, `usage_complete: true`, `environment_failures: []`, `assigned_paths: ["docs/notes.md"]`, `files_changed: ["docs/notes.md"]`.
- Review: `decision: "accept"`, `required_accepts: 3`, `validated_accepts: 3`, `rejected_lenses: 0`, `procedural_failures: 0`.
- Token usage (`supervisor_aggregate`): `270,196` input / `8,203` output = `278,399` total (all `process_observed`); Worker (`claude-haiku-5-5`): `97,384` total; Auditors (`claude-sonnet-5-6`): `8,934` + `12,614` + `159,467` total.
- Candidate patch: `275` bytes, `sha256: b4396e756de86844ebed494d5e01fbf3533a66a22b14382503cf4451ca20da96`, `diff_oid: 9d683ab713b0e5f79054bcad4447a663c5428b4d`, `candidate_tree: f3fce9e3792cfa43d28f2031ea982f3ca1241a37`.
- Residual units: `0 loaded units listed`.

### Embedded Linux micro-VM offline preflight and qualification boundary (Phase 5v-a)

**P0 scope.** macOS standardizes on [Lima](#scripted-lima-helpers). Both
`mars-macos-setup.py` and `mars-macos-run.py` default to the unified
`mars-runtime` name (matching Windows WSL2) while automatically detecting
existing `mars-linux` VMs and honoring explicit `--vm mars-linux` or
`MARS_LIMA_VM=mars-linux`.
The embedded `Virtualization.framework` VM remains dormant. Phase 5v-e
signing, notarization and live signed guest qualification are optional future
work and do not gate P0.

- Native (unbridged) `mars doctor` on macOS — reached when no Option A Lima
  `mars-runtime` (or legacy `mars-linux`) bridge (`crates/mars/src/macos_vm_bridge.rs`) is active or when
  `MARS_MACOS_NO_VM_BRIDGE=1` is set — stays strictly offline and read-only. It
  adds only the optional `storage.observations.macos_route.embedded_vm`
  observation via in-process `sysctlbyname`, root-to-target ancestry-checked
  bounded non-symlink file reads, and static `Security.framework` inspection
  invoked with `kSecCSNoNetworkAccess` (`1 << 29`) only on helper paths bound
  by a cryptographically verified manifest. That native path launches no helper
  or subprocess, attaches no disk, boots no VM, creates no state, and performs
  no network or trust-server lookup; Schema v2, all 11 host checks, all 10
  storage checks, the 24-line text layout, native `platform=FAIL`, and the
  failing exit status remain unchanged. (When `limactl` and a configured
  `mars-runtime` or legacy `mars-linux` VM exist and `MARS_MACOS_NO_VM_BRIDGE` is unset, `mars doctor`
  routes through `crates/mars/src/macos_vm_bridge.rs` to execute the guest Linux
  `mars doctor` inside Lima instead of emitting the native macOS report.)
- Qualification and production authorities stay cryptographically separated:
  qualification permits and receipts use the `Qualification` Ed25519 trust root
  and single-use consumption records held under an exclusive host-wide lock;
  detached production policies and monotonic revocations use the separate
  `Production` Ed25519 trust root (with distinct key material enforced across
  purposes) and deny admission by default when absent.
- `QualificationHelperIdentity` requires an invocation-bound consumed
  qualification permit token (`ConsumedQualificationPermit`) and accepts only
  the permit's declared signing mode (`ad_hoc` or pinned `developer_id`).
  `ProductionHelperIdentity` requires a verified detached production policy,
  pinned Developer ID Team ID, pinned designated requirement, Hardened Runtime,
  and `com.apple.security.virtualization=true` (rejecting any presence of
  `com.apple.vm.networking`), and explicitly refuses
  `SecCodeSignatureFlags::adhoc`. Running-helper checks verify both an
  on-disk `VerifiedOnDiskHelper` witness and the expected supervised PID and
  high-resolution creation timestamp.
- GitHub-hosted `macos-latest` (arm64) runners do not support nested
  virtualization, so CI validates portable Rust compilation, signature/policy
  fixtures, offline doctor contracts, and `Helper.swift` compilation/no-boot
  preflight only. Phases 5v-b through 5v-d implement the host-side Rust
  `AF_VSOCK` framing/session contracts, 4 KiB sector-aligned seed/firewall
  contracts, six-class teardown + freeze/thaw state machine, `image.nix`
  default-deny `nftables`/preflight systemd units, and `Helper.swift` (`0.4.0`)
  lifecycle/pause/stop controls; the guest `AF_VSOCK` daemon, guest seed-disk
  reader/cgroup executor, host vsock socket bridge, live signed guest VM boot,
  and production release activation remain open for Phase 5v-e.

On Apple Silicon the guest is `aarch64-linux`. The flake lists that system.
Live containment for the embedded VM remains open. Distribution restrictions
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
