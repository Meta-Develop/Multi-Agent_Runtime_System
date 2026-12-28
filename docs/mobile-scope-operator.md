# Everyday mobile observation and returning to a durable run

Scope is the real read-only client embedded in `mars scope serve`. Open its normal
root URL through an **already authenticated private access route** that you own.
The observer stays bound to loopback; a phone's `localhost` refers to the phone,
not the desktop. If you do not already have a suitable route, use your authenticated
desktop. This change does not establish remote
access. Do not expose Scope publicly or change its Host checks, firewall,
Tailscale, or bind address to make this page work.

## On a phone with an existing route

1. Open your existing Scope URL. Live is the default page. The connection badge
   reports the stream connection, not whether a particular worker is running.
2. Choose **Project**, **Family**, then **Run**. The selection line shows the full
   identity; a bare run name can exist in multiple repositories and families.
   **Refresh runs** reads the current inventory after a new run is created or
   after access recovers. It preserves the selection and opens a fresh stream,
   replacing the browser's history and replay position. Use it after a server
   restart; stream event IDs are local to that server process.
3. At narrow widths, read the session status list and normalized event stream
   instead of panning a large canvas. Status comes from recorded normalized
   events, not inferred from an open connection. Every status row names its exact
   repository, family and run, even when different runs share session or worker
   IDs in the default Session view. History/replay controls affect
   only this browser's event cursor. Use **Jump to live** to return to its edge.
4. **Return to this exact run** is an ordinary Scope link carrying `repo`,
   `family`, and `run`. It opens that identity in Live. Bookmark it only in your
   own browser if desired; MARS does not persist it. The link contains run
   identity, never a pairing invitation. It neither launches a model nor resumes
   a process. Catalog's **Open live** uses the same filter contract.
5. If the identity is no longer discovered, Scope preserves the filters and says
   it is unavailable; it does not choose a replacement. If project discovery
   fails, restore your existing private route and press **Refresh runs**. During
   stream reconnects, previously displayed events may be stale. Automatic
   reconnects retain history and show a partial-history warning, including after
   new events arrive; **Refresh runs** reloads the available history. The browser
   retains at most 2,000 events and reports partial history when older events
   are dropped. A connected but quiet stream does not prove progress or success.

Scope has no pairing, terminal, authentication, or command execution API. It
cannot create an authenticated route, open another device's desktop,
or map MARS run IDs to provider conversation IDs. Its relative API requests
stay on the origin you opened: `/api/projects` and `/api/stream`; the existing
per-run events endpoint remains unchanged.

## Return from an authenticated desktop

On your already authenticated desktop, or in an existing terminal on the same
execution host, return to the exact repository and durable
MARS run. The selection displays the repository path **on the observer host**;
WSL paths are not Windows paths. For the `o2` family, check `mars --help` on
that host. If the command list includes top-level `status`, use this read-only
query:

```text
mars status '<exact-run-id>' --repo '<exact-repository-path>' --json
```

If the installed build exposes the legacy `supervise` group instead, use
`mars supervise status` with the same operands. Earlier builds can interpret
an unrecognized top-level command as an instruction.

Replace the placeholders with your own recorded identity and quote them for the
terminal's shell (the example uses POSIX/PowerShell single quotes; embedded quotes
need shell-specific escaping). The run ID is not a provider session ID. Check the
reported run and state before taking any further action. `mars status`
reads the durable run; `mars resume` performs finalization and is **not** a
read-only substitute. No execution resume command is offered by Scope. Other run
families do not receive a guessed status/resume command; use their existing
first-party operator workflow or the exact Scope observation link.

## Which device runs what

| Component | Execution location | Authority |
| --- | --- | --- |
| MARS durable run and Scope observer | Existing desktop/WSL execution host | Existing run authority; Scope only reads artifacts |
| Scope HTML, phone list, filters and replay | Browser on the phone or desktop | Read-only existing Scope API; no shell |
| Manual `mars status` | Authenticated terminal on the MARS run's host | Read-only durable status; no model launch |
