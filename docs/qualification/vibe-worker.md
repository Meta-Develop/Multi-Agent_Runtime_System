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

Offline coverage proves argv, refusals, usage settlement and privacy. It does
not prove installed-CLI behavior or live provider behavior. The live read-only
qualification is **not yet run** (#879) and needs a Vibe credential
(`MARS_VIBE_CREDENTIAL_FILE` dotenv or staged OIDC) provisioned through the approved credential workflow on an isolated Linux
qualification host; never copy credential stores or login state into a guest.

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
