# Concurrent Codex token refresh (#1039)

Private staged homes must not share a rotating ChatGPT refresh token. MARS
locks the source before reading it, requests `account/read` with
`refreshToken: true` when expiry is within three days (or the launch budget),
and keeps exclusive custody until the refresh-capable child has ended and its
rotated credentials have been persisted. Later launches reload the source.
Fresh children receive an empty refresh-token string and can run concurrently.
An uncertain refresh leaves a durable fence; retrying the old credential is
unsafe. This also coordinates separate MARS processes using the same source.

## Deterministic Linux regression

Run in the repository-pinned shell on Linux:

```sh
umask 077
nix develop . -c cargo test --locked --lib external_agent::codex_auth_writeback::tests::
nix develop . -c cargo test --locked --lib external_agent::codex_app_server::tests::
```

The expired-token and near-expiry fixtures each start four separate caller
processes against one synthetic source. A local mock app-server permits exactly
one rotation and records any attempted reuse. Every later child must receive
the rotated access token and no refresh credential. All three access-only
targets must overlap before their turns can proceed. The near-expiry case
starts with an access token valid for another day, proving proactive refresh
rather than recovery from expiry. No provider, login, real credential, or model
turn is involved. These tests do not establish live provider compatibility.

## Live provider acceptance (manual gate)

Use an admitted Linux host and the existing selected account under the
[qualification prerequisites](README.md). Use a dedicated qualification account
with known refresh custody; do not compete with unrelated clients using that
account. Do not copy a login into another guest, alter a real JWT, change the
host clock, print credentials, or deliberately reuse an old refresh token.

1. Record the accepted MARS source commit and binary identity, Codex version,
   Linux containment evidence, and non-secret selected-account receipts. Use
   the existing trusted account-management route to confirm that the access
   token is still valid but within the three-day refresh margin. If no such
   account is available, leave this gate pending until natural near-expiry.
   Record only issuance/expiry times and local clock offset from existing
   non-secret diagnostics, never the JWT itself.
2. Start an already-qualified bounded workload with at least four overlapping
   Codex assignments using that source. Include two separate MARS coordinators
   if cross-process behavior is being qualified. Supervise all process trees
   through completion using the host's accepted task supervisor; use separate
   run ids and runtime directories, and preserve unrelated workloads.
3. Check private protocol and supervisor evidence for a single proactive
   `account/read` request before its `thread/start`, successful contained exit,
   and successful rotated-auth persistence before waiting launches proceed.
   Record only event ordering and counts. Do not enable raw credential logging
   or retain auth files or refresh-token fingerprints as qualification output.
4. Confirm that subsequent assignments complete and their access-only execution
   overlaps. Run a second bounded batch against the same source: it must use
   the rotated access credential without another proactive refresh while that
   token remains outside the margin. Require no `refresh_token_reused`, expired
   access-token failure, stranded waiter, or unsettled fence.
   A provider that leaves the refresh token unchanged, or issues access tokens
   still inside the margin, does not satisfy this gate; record that behavior
   rather than assuming the mock's longer token lifetime.
5. Collect the ordinary run reports, containment/cleanup evidence, versions,
   concurrency counts, and redacted event timeline. Record pass/fail separately
   from the deterministic regressions and keep provider errors visible.

A refused, malformed, interrupted, or uncertain refresh is a failure of live
qualification, even when the source is correctly fenced. Preserve the fence
and recover through the authorized account-management route; never clear it
manually to make a retry pass. This procedure records no completed live run.
