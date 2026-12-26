# Vibe Worker qualification

Evidence reviewed 2026-12-11 for #879 and #1098. The CLI reference is Mistral
Vibe 3.2.1, released 2026-12-03. Its programmatic interface accepts a prompt
file, streams structured messages, and documents an `export.json` with
per-invocation usage even on infrastructure failure (exit 2).
[Release](https://github.com/mistralai/mistral-vibe/releases/tag/v3.2.1) ·
[Programmatic contract](https://github.com/mistralai/mistral-vibe/blob/v3.2.1/docs/programmatic-mode.md)

## Linux loopback capacity regression

`vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage` runs a
direct terminal Worker through the supervisor assignment loop and the verified
external Vibe adapter. A small executable implements the Vibe wire contract
and connects only to the test's ephemeral IPv4 loopback stub. Each launch
receives a different prior usage export payload followed by an HTTP 429 with
`backend_out_of_capacity` and code `3505`. The executable derives the SDK
error envelope from the response and exits 2. The test supplies an isolated
synthetic credential through the real private staging and child environment
path.

The checks cover typed status and code, verified process cleanup, exact token
settlement before retry, one recorded 250 ms retry, and the terminal typed
failure after the second rejection. Both attempts' reported usage is retained
and unpriced token-only settlement keeps dispatch available. The executable
and HTTP responses are fixtures. Installed Vibe behavior and live Mistral
qualification require separate evidence. A missing or malformed usage export
still follows conservative settlement.

Run the ignored qualification test explicitly from an already configured Linux
systemd user manager with delegated cgroup v2 and the repository's pinned
toolchain. Use a private `TMPDIR` for test scratch. The case requires successful
execution through the verified sandbox to pass.

```sh
systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$PWD" -- \
  cargo test --locked --lib vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage -- --ignored
```

## Read-only lane contract and live qualification

Vibe is admitted as a writable `non_delegating_terminal_worker` (parent-held
journal shell under the Linux writable sandbox) and as a read-only role
(`researcher`, `auditor`, `gate_classifier`, `child_orchestrator`). The
read-only launch uses the immutable argv template from
`runtime_adapter::vibe::read_only_argument_template`, whose
`--enabled-tools read_file` disables `bash`, `write_file`, `edit` and
subagents. `external_agent` refuses any read-only Vibe launch that does not
match that template or lacks a read-only lifecycle role
(`vibe_read_only_profile_and_missing_selection_are_refused`). The credential
is read by the adapter only from `MARS_VIBE_CREDENTIAL_FILE`: an absolute path
to a current-user-owned, mode-0600 regular dotenv file containing
`MISTRAL_API_KEY=...`. The adapter never consumes an ambient `MISTRAL_API_KEY`
and injects the value into the child environment only. Alternatively a staged
OIDC session from the operator's `~/.vibe/` (`oidc_tokens.json`, owner-only
0600) is supported; absent both, the adapter refuses the launch fail-closed
before the Vibe process starts.

Offline coverage proves argv, refusals, usage settlement and privacy. The
live read-only Researcher passed on 2026-12-26 (#879). For a repeat run,
provision the dotenv file or staged OIDC session through the approved
credential workflow on an isolated Linux qualification host. Never copy
credential stores or login state into a guest.

Host preflight (no provider call):

```bash
export MARS_VIBE_BIN="/absolute/canonical/path/to/vibe"
test -f "$MARS_VIBE_BIN" && test ! -L "$MARS_VIBE_BIN" || exit 1
"$MARS_VIBE_BIN" --version > "$OUT/vibe-version.txt"
sha256sum "$MARS_VIBE_BIN" > "$OUT/vibe-sha256.txt"
"$MARS_VIBE_BIN" --help > "$OUT/vibe-help.txt" || exit 1
for flag in --enabled-tools --workdir --max-turns; do
  grep -q -e "$flag" "$OUT/vibe-help.txt" || { echo "missing $flag" >&2; exit 1; }
done
```

Stop on a version or flag mismatch against Vibe 3.2.x. Then run a fresh
explicit Codex plan with one `read_only_researcher` on runtime `vibe` (exact
model, assigned source paths, no nested assignments) following the shared
preparation contract and the Researcher recipe in
[DeepSeek headless](deepseek-headless.md), but **replacing its DeepSeek
credential check** with a Vibe one (`MARS_VIBE_CREDENTIAL_FILE` points to an
absolute 0600 dotenv file owned by you, or a staged OIDC session exists; never
echo its contents), and substituting
`--additional-runtime-bin "vibe=$MARS_VIBE_BIN"` and a prior file admitting the
exact `vibe:<model>` pair. Acceptance requires exit 0, empty `commands_run`,
zero observed diff, inspection evidence of a successful `read_file` on an
assigned path, complete usage settlement, and independent review of the
redacted stream. Record host, account, executable hash, dates and run ids.
Keep the writable Worker acceptance separate.

## Public per-effort evidence

The [prior format](priors/README.md) requires a dated candidate for the exact
runtime/model/requested-effort combination plus a usable reference on the
same benchmark/version/metric and a justified task-class mapping. Mistral
publishes `deepseek-v4-1-flash-1017` and `zai-glm-5-3` as hosted model IDs. The
current Vibe adapter places only the model in its immutable argv and generated
model configuration. A requested effort in the supervisor record does not
configure the model call. [DeepSeek on Mistral](https://docs.mistral.ai/models/deepseek-v4-flash-1017) ·
[GLM on Mistral](https://docs.mistral.ai/vibe/code/cli/configuration#providers-and-models)

- VulcanBench Frontier v4 (published 2026-10-23) measured DeepSeek V4.1 Flash
  1017 at Low, High, and Max through DeepSeek Harness 0.2.1-rc.2 on DeepSeek's
  API. Those measurements bind that harness and provider. [Benchmark report](https://vulcanbench.com/benchmarks/swe-v4-deepseek-flash-v327.html)
- Terminal-Bench 4.1 lists DeepSeek V4.1 Flash 1017 at Max (2026-10-17 entry)
  and GLM-5.3 at Max (2026-08-14 entry) with Claude Code. The exact GLM and
  Flash model labels are distinct. [Publisher leaderboard](https://www.tbench.ai/?efforts=all&version=4.1)
- Z.ai reports GLM-5.3 Terminal-Bench 3.0 at Max with Claude Code 2.1.207.
  Its Terminal-Bench 2.1 footnote specifies the harness and sampling settings
  without an exact requested effort. [Z.ai model card](https://huggingface.co/zai-org/GLM-5.3#footnotes)

No Vibe public prior row is supported by the reviewed evidence. Import needs
a launch-bound effort for the exact Vibe/Mistral model and a dated evaluation
with a comparable eligible reference. Writable Worker and read-only
Researcher live evidence remain separate qualification gates.

## 2026-12-26 live qualification (#879, #1098)

The clean `linux-aarch64` build of `mars 0.4.0` at
`db87ff0101002185877d2add1f3d0a170174145f` had SHA-256
`3f5fb8a6938786841251ddd9a83b3741853affe75bf4a0dede103a5c312c71d8`.
The writable run used `784c59c3`. The CLIs were Codex CLI 0.179.0 and
Mistral Vibe 3.2.4 (SHA-256
`4c4dbcff2e124894d243a13725bb08264eb4146f0366042835f97d3d9d6bf4ec`).

### Linux loopback HTTP 429 (#1098)

On `db87ff01`, the ignored test
`vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage`
passed 1/1 in 37.20s (exit 0) under `systemd-run --user --scope -p Delegate=yes`
with `--ignored` after the assertion was aligned with `BudgetAction::Degrade`
and `BudgetReason::MissingPricing`.

### Live Worker and Researcher (#879)

Both `run` and `collect` exited 0 for each lane. Both reported
`status=succeeded`, `run_lifecycle=finalized`, `accepted=true`,
`publishable=true` and `usage_complete=true`. In each run, 3/3 independent
Codex `gpt-6.3-astra` auditors accepted and zero `mars-*` units remained.

- Writable Worker `qual-vibe-879-rw-784c` (`784c59c3`, 1m49s) produced a
  1,192 B candidate patch. All 5/5 unittest cases passed.
- Read-only Researcher `qual-vibe-879-ro-glm-db87` (`db87ff01`, 251s or
  4m11s) reported `files_changed=[]`.

Both Vibe roles used `zai-glm-5-3` with requested effort `high`.
The `process_observed` counts below show total tokens (input / output).

| Lane | Vibe 3.2.4 | Auditors | Total tokens |
| --- | ---: | ---: | ---: |
| Worker | 82,167 (80,878 / 1,289) | 84,714 (83,675 / 1,039) | 166,881 |
| Researcher | 43,307 (35,068 / 8,239) | 112,861 (108,073 / 4,788) | 156,168 |

Checkbox 5 of #879 remains open. Dated public per-effort benchmark priors
require evidence that the launch bound the requested effort.
