# Peer-native supervised SSH Codex execution

This is an opt-in provider path inside the existing supervised SSH lifecycle.
It does not change the protocol or establish physical two-host qualification.
The coordinator continues to treat remote output and usage as candidate data.

On the explicitly selected Linux peer, the operator may install
`ROOT/native-runtime.json` beside the helper's session directories:

```json
{
  "version": 1,
  "host_id": "paired-peer",
  "runtime": "codex",
  "account_id": "peer-selected-account",
  "model": "operator-selected-model",
  "effort": "high"
}
```

`ROOT` must be canonical, current-user-owned and private (`0700`). The file
must be a single-link regular file, current-user-owned, with no group or other
permissions (normally `0600`), no symlink components, and at most 16 KiB.
Unknown fields, unsupported versions/runtimes, mismatched host identity and
invalid identifiers refuse admission. This file contains no credentials.
Only this peer-local operator capability enables native execution; plan,
transport and candidate JSON fields cannot enable it.

The capability applies to new assignments under this root. Without the file,
new assignments retain the existing strict offline sandbox and private runtime
home. An invalid file refuses execution. The decision is frozen before launch
intent in helper-owned `native-launch.json`, before acknowledging a new stage.
Native Stage also prepares the required protected controls and a standalone
Git repository at the provider's working directory. Its HEAD and index describe
the staged workspace, and the native profile exposes its Git metadata and
control roots read-only. The helper retains the outer repository as the
collection baseline and returns patches under `workspace/`. The freeze binds
the private workspace to the assignment. Before publishing the freeze, Stage
flushes prepared files and directories within the owned session, including
both Git stores. After publishing the freeze, the helper flushes the held
session directory and then the held helper root before acknowledging Stage,
including on exact replay. Stage creates private Git directories even under a
group-writable umask. A configuration, account, workspace preparation or
flush failure rolls back the owned partial stage.
Replaying Stage or Launch requires the existing frozen decision to match the
exact staged launch. Neither operation selects from current operator config.
A crash after `stage.json` but before `native-launch.json`, or a predecessor
stage with a missing/corrupt/mismatched decision, is explicitly refused even
when the current operator config is absent. Its prior offline/native status
cannot be inferred. The helper preserves that state for exact-stage discard
(if unlaunched) or submitted-work reconciliation; it never overwrites the old
decision, repairs a collided session, or relaunches submitted work.
An unlaunched native predecessor whose freeze lacks prepared workspace evidence
requires exact-stage discard before a fresh attempt.
Removing/changing the operator file does not change an already admitted
assignment. Use the ordinary typed control operation to stop an admitted assignment. A frozen decision is not
permission to relaunch: the existing write-ahead intent and runner tombstone
still prohibit duplicate launch after a lost reply or restart.

The peer's CAM authority must already select the configured Codex account.
The installed authority socket is used when configured; otherwise the peer's
local CAM registry is consulted. Absence, a different selected account or an
unavailable authority refuses admission. The helper does not select an account,
modify authentication, copy coordinator credentials, consult ambient Codex
authentication as fallback, or try another peer. The selected authority,
account incarnation and revision remain frozen, and the verified runner
acquires/revalidates the existing selected-account lease before credential use.
Normal credential staging, refresh settlement and source revalidation apply.

The supported wire shape is the existing typed `codex exec --json` candidate:
optional model, reasoning effort, `--disable multi_agent/goals`, the declared
`input/schema`, `output/result`, and final stdin marker. An explicit model or
effort must match the operator profile. Other configuration overrides,
including `model_provider`, are refused. The helper reconstructs the native
command using the pinned model/effort and hardened native permissions; it does
not forward arbitrary wire arguments. Codex native delegation is disabled.
The trusted system Codex executable and Linux native confinement prerequisites
remain mandatory; a private `ROOT/bin/codex` fixture never gains provider access.

A private, nonserialized capability binds the full transport request, execution
identity, exact command and input receipts to the frozen helper launch. It does
not impersonate a coordinator Worker or create coordinator claims, journals,
process grants, budget grants or selection observations. The runner checks the
command, inputs and native Git proof before credential use and again at the
paused child start gate, after containment setup.
Ordinary local observation guards are unchanged when this capability is absent.
Provider access uses the existing `ExternalCodexProfile`, private credential
home, inner Codex permissions and verified process-tree containment.

Both modes observe the same `cancel.json` control file and pass cancellation
to their native runner. The native containment owner drains and escalates its
owned process tree. Uncertain process-tree custody never produces a terminal
receipt or authorizes collection/cleanup. A quiescent native refusal, timeout
or error yields a nonzero terminal outcome. Captured events remain bounded;
truncation is represented as an absent event capture, never reconstructed.
`native-observation.json` retains the actual peer-native report and accounting
observations even if later completion fails. It is diagnostic evidence only,
not trusted shared-account settlement on the coordinator. The ordinary result
file and bounded event collection remain candidate evidence.

Deterministic tests cover capability/default selection, strict schema/path and
metadata validation, selected-account refusal, crash-window/predecessor refusal,
exact frozen native/offline replay, genuine hardened command/account admission,
command/input/identity mutation, cancellation handoff, and output/terminal
retention. A native Stage round trip exercises the production controls, release
validation, text patch collection, scope rejection and cleanup using the
workspace created by Stage. These tests use synthetic account data and do
not prove provider execution.

Live qualification remains opt-in and requires existing authorized peer account
access, the trusted provider runtime, and delegated Linux containment. Record:

1. The selected paired peer, model/effort and account incarnation, with no
   credentials in reports; demonstrate actual provider work on that peer.
2. Shipped coordinator selection/dispatch, staged repository transfer, bounded
   candidate return, durable import, local validation/review, and cleanup on two
   physical hosts. A loopback, fixture or virtualized transport is insufficient.
3. Cancellation, nonzero exit, lost replies and restart reconciliation with
   exactly one launch and no surviving owned processes.
4. Conservative shared usage settlement through separately trusted account
   authority. Remote JSON/native observations cannot manufacture that authority.

Keep #717, #1107 and their umbrella qualification open until those live and
coordinator acceptance gates have independent evidence.
