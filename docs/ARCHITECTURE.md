# Architecture

zero-trust-mcp is a real MCP server (not a reference implementation with
built-in access control bolted in) that sits in front of real upstream
MCP servers -- Google Drive and Slack in v1 -- and enforces per-agent-
identity, deny-by-default policy on every tool call, with a full audit
trail. See `HANDOFF.md` for full project background/scope; this
document is the technical design, updated as real decisions get made.

## Real investigation this design is based on

- `pam-sim`'s "Agent Injector" (the pattern this project is explicitly
  modeled after) turned out to be HashiCorp Vault's own Kubernetes Agent
  Injector -- a mutating admission webhook operating at the Kubernetes
  API layer. The mechanism doesn't transfer to MCP at all; the
  conceptual shape (intercept -> decide -> forward/deny, and a real
  lesson `pam-sim` already learned the hard way -- `failurePolicy:
  Ignore -> Fail`, i.e. a policy gate must fail closed) does.
- Claude Code's existing Google Drive/Slack MCP connectors
  (`https://drivemcp.googleapis.com/mcp/v1`, `https://mcp.slack.com/mcp`)
  are `claude.ai config`-scoped -- managed at the account level, not
  something a local proxy can transparently redirect. Non-negotiable #5
  ("point Claude Code's own MCP config at this gateway instead of
  directly at Drive/Slack") is satisfied by adding zero-trust-mcp as its
  own, separate local MCP server entry, not by intercepting the existing
  connector's session. Forwarding an *approved* call through to the real
  Drive/Slack backend needs the gateway's own OAuth credentials --
  deliberately deferred past this session (see HANDOFF.md).

## Transport: Streamable HTTP, not stdio

The deployment requirement ("a gateway must stay up and listening",
persistent systemd service, not a timer) settles this: stdio MCP servers
are spawned per-connection by the client and don't listen for anything
in the network sense. Streamable HTTP (`MCPServer.run(transport=
"streamable-http", ...)`, confirmed as a first-class supported mode in
the installed `mcp` v2.2.0 SDK) is the only one of the two transport
options that's actually a persistent, listening service.

## Context management (the flagged biggest risk)

Confirmed by reading the SDK's own `mcp/server/context.py` and
`mcp/server/runner.py` before designing anything: this problem is mostly
already solved by the SDK itself, not something to hand-roll.

- **Session keying**: Streamable HTTP's own `Mcp-Session-Id` mechanism
  (the real, protocol-defined session correlation header) is handled
  natively by `MCPServer`'s session manager (`session_idle_timeout`,
  `max_sessions` are real constructor parameters) -- no custom
  connection-id-keyed dict needed.
- **Identity binding**: resolved once per request from the real
  `Authorization` header (`ctx.request.headers`, a genuine Starlette
  `Request` object for this transport -- confirmed by reading
  `mcp/server/streamable_http.py`), via `identity.resolve_identity()`.
  Because the header is present on every request in a session (not just
  the first), identity resolution is naturally consistent across a
  session's whole call sequence without needing to cache anything
  server-side -- simpler than session-keyed identity caching, and
  correctly handles a case a cache would get wrong: a client that
  reconnects mid-session with a different token is re-evaluated
  correctly on the very next call, not stuck with a stale cached
  identity.
- **Enforcement + audit point**: one `ServerMiddleware`
  (`middleware.py`), wrapping every inbound request/notification
  (confirmed via `ServerMiddleware`'s own docstring: it runs "before any
  validation, lookup, or handshake"). Centralized here rather than
  duplicated per-tool.
- **Not used**: the SDK's full OAuth-aware `TokenVerifier`/`AuthSettings`
  subsystem. Reading `mcp/server/mcpserver/server.py` directly showed
  `token_verifier` requires `AuthSettings` (`issuer_url`/
  `resource_server_url`) the moment it's supplied -- real OAuth 2.0
  authorization-server/protected-resource-metadata machinery, a
  disproportionate amount of new infrastructure for binding one static,
  pre-shared bearer token to one real identity. `identity.py` does the
  simpler, still-real thing (reads the raw header, checks it against a
  real token map) instead. Revisit if this gateway ever needs to sit
  behind an actual external identity provider.

## Enforcement point: `tools/call` only

`ZeroTrustMiddleware` enforces policy (`policy.is_allowed()`) only for
the `tools/call` method -- the actual invocation, matching non-
negotiable #2's own wording ("blocks calls at invocation time").
`tools/list` (discovery) is allowed through unconditionally: describing
the API surface isn't the same action as executing part of it, and an
agent needs to be able to see what exists in order for a human to ever
grant it anything. Every request is still logged regardless of method,
for a complete trail.

## Policy: deny-by-default, now backed by a real loadable file (session 5)

`policy.ALLOWED = {}` was the hardcoded, permanently-empty v1 state
through session 4. As of session 5 it's populated once at startup by
`policy.load_policy()`, reading real JSON from `ZTMCP_POLICY_PATH` --
see `policy/allowlist.json` (committed) and `policy.py`'s own module
docstring for the full reasoning inline. Empty is still the correct
*default and fallback* state -- there remains no "nothing configured,
so allow" path anywhere in this codebase, on load failure or otherwise.

**Granularity, checked against what's actually registered, not
assumed**: `(identity, tool_name) -> bool`, matching `tools.py`'s 5 real
schemas. One real, meaningfully-different-risk parameter exists --
`drive_share_file`'s `role` (reader/writer/owner) -- but neither of the
project's own stated real policy examples ("read Drive files but not
share them," "post to Slack but not read DM history") needs parameter-
level constraints, so v1 stays tool-level only. `drive_share_file`'s
`role` gap is flagged directly in `policy/allowlist.json` itself via a
`"_notes"` key (not just here), so a future reader can't mistake a
tool-level grant for a fully-scoped one without reading this doc.

**File format: JSON, a closer real precedent than expected**. Checked
this portfolio's existing config-format usage rather than picking one
by default: YAML here is exclusively IaC (k8s manifests, Ansible, GH
Actions); TOML is exclusively `pyproject.toml`. For hand-edited
policy/identity config specifically, real precedent exists: MIG's
`config/identity_map.json`, and two files literally named
`*-policy.json` (`iam-auditor-ai/iam-auditor-policy.json`,
`grc-access-ai/grc-platform-policy.json`). JSON matches established
practice, not a default choice.

**Whole-file-reject vs. per-entry validation -- decided explicitly,
whole-file wins**. Considered both. Per-entry tolerance (drop the bad
entry, keep the good ones) avoids an availability cliff from one typo,
but produces a state that's dangerous specifically *because* it looks
normal: a silently-dropped entry is indistinguishable, from the
outside, from an intentional deny-by-default "no entry" state --
someone could go a long time not noticing a grant silently failed to
apply. Whole-file-reject is loud and unambiguous instead: the entire
file is rejected, `ALLOWED` becomes `{}`, and a `logging.critical()`
line names the exact problem. This is the same "fail closed, not open"
lesson this project has followed since `pam-sim`'s
`failurePolicy: Ignore -> Fail` correction (session 1) -- applied here
to policy *loading*, not just policy *enforcement*. The cost (one typo
denies everything until someone notices and fixes it) is small and
acceptable at this gateway's real scale (a handful of identities,
personal use); the benefit is that a broken policy file is always
loud, never silently degraded. Confirmed live, not just in unit tests
-- see below.

**The fallback is operationally loud, not blended into startup
chatter**: every failure path logs via `logging.critical()` with a
fixed `"CRITICAL: policy load failed"` prefix, naming the specific
problem (missing file, JSON parse error, wrong shape, or the exact
unknown tool name/identity). Confirmed live in `journalctl` output
(below) -- immediately greppable, unmistakable as a real incident.

**Path discipline, confirmed live rather than assumed**: `ZTMCP_POLICY_PATH`
follows the same absolute-path recommendation as `ZTMCP_AUDIT_LOG_PATH`/
`ZTMCP_DRIVE_TOKEN_CACHE_PATH`. Given last session's exact lesson (don't
assume SELinux behavior), checked live rather than reasoning from
memory: started the systemd-managed process and ran `ps -Z` on it --
`system_u:system_r:unconfined_service_t:s0`, **not** the `init_t`
domain that blocked `EnvironmentFile=` reads in session 3.
`EnvironmentFile=` is read by PID1 itself; a file read by the *child
process* (this policy file) runs under a much less restrictive domain
and hits no equivalent denial. Confirmed: the policy file needs **no
`ReadWritePaths=` change** -- it's read-only to the process, and
`ProtectSystem=strict` only restricts writes; reads outside the
carve-outs are already permitted. `deploy/zero-trust-mcp.service` is
unchanged this session.

**Committed to git, unlike `.env`/secrets -- confirmed safe first**:
`policy/allowlist.json` is version-controlled, matching MIG's own
`identity_map.json` precedent (an access-control decision benefits
from git history the same way any other decision does), not gitignored
like a credential. Confirmed explicitly before treating it that way:
`identity.py`'s `resolve_identity()` returns `AGENT_TOKENS.get(token)`
-- the human-chosen label *value* from `ZTMCP_AGENT_TOKENS`'s map
(e.g. `"claude-code"`), never the token itself or anything derived
from it. Identity strings in the policy file are purely symbolic role
names, the same class of string as MIG's `"admin-user"`/`"guest-eve"`
-- a different class of thing from a secret, safe to commit.

**Not audited via `AuditLogger`/`audit.jsonl`**: a policy load is a
startup/lifecycle event, not a per-request tool-call-attempt -- that
file's actual contract, per non-negotiable #3's own wording. Logged to
stdout/stderr instead, captured by journald under systemd -- the
already-established channel for this class of event (uvicorn's own
startup lines already land there, confirmed in session 3).

**Restart-required, not hot-reload -- confirmed, not just assumed**.
Hot-reload would reintroduce session 3's "does deny-by-default hold
across a state transition" question without a clean process boundary
(a trigger mechanism -- SIGHUP? file-watching? -- a request straddling
a reload, a reload failure corrupting in-memory state mid-update) --
real complexity with no stated need driving it. `systemctl restart` is
already live-proven (session 3) and takes seconds. Deferred, not built.

**A real correction to session 3's restart-proof scope**: that proof
rested explicitly on `policy.ALLOWED` being a *hardcoded* module-level
dict with no external state -- "a fresh process re-imports the
identical empty dict every time." That specific reasoning no longer
covers the current code: deny-by-default now depends on `load_policy()`'s
correctness, which is new code the old proof never exercised. The old
proof remains true as a historical fact about the pre-session-5 code;
it does not automatically extend to the loader. This session re-proved
it from scratch against the real loader (below).

**Proven live, both directions, each through a real restart**:
1. Real policy file (`policy/allowlist.json`, granting `claude-code`
   `drive_list_files`/`drive_read_file`) -- `systemctl start`, clean
   load (no `CRITICAL` line), real client-SDK calls confirmed
   `drive_list_files` now recognized as allowed by policy (forwarded --
   see the bug noted below) while `drive_share_file`/`slack_post_message`
   stayed correctly denied. `systemctl restart`, same three outcomes
   confirmed identical -- grants persist correctly across a restart.
2. Deliberately corrupted file (`{not valid json at all`) -- `systemctl
   restart`, real `CRITICAL: policy load failed -- ... is not valid
   JSON (Expecting property name enclosed in double quotes: line 1
   column 2 (char 1)); falling back to deny-all` line in `journalctl`,
   real client-SDK call confirmed even the previously-allowed
   `drive_list_files` was now denied. **Restarted a second time with
   the same corrupted file still in place** (the explicit addition to
   this session's scope) -- the same `CRITICAL` line fired again, fresh,
   and deny-all was reconfirmed via a real client call -- no stale-
   cached-state bug on re-invocation.
3. Restored the real, good file, `systemctl restart` once more --
   clean load, no `CRITICAL` line, confirming recovery isn't stuck in a
   bad state either.
4. Clean teardown: `systemctl stop`/`systemctl disable`, confirmed
   `inactive`/`disabled` afterward.

**A real bug found live during this proof, not part of this session's
scope, not fixed here**: the audit log for the real, policy-allowed
`drive_list_files` call above reads `decision: "allowed", reason:
"explicit allow-list entry matched, forwarded successfully"` -- but
the actual result returned to the client was `is_error=True, text=
'Error executing tool drive_list_files'` (a real backend failure, no
Drive credentials configured). The `mcp` SDK's own tool-invocation
wrapper appears to catch a handler's raised exception (session 2's
`BackendForwardingError`) *before* it reaches `ZeroTrustMiddleware`'s
`try/except` around `call_next()` -- `call_next()` returns normally
(a `CallToolResult(is_error=True)`), so middleware never sees an
exception to catch, and logs `"allowed"` unconditionally. Session 2's
own `forwarding_error` unit tests never caught this because they used
a fake `call_next` that directly raises, which doesn't match the real
SDK's actual behavior. This means `forwarding_error` may never
actually be reachable in the live system as currently wired -- a real
audit-trail-accuracy gap (non-negotiable #3) worth a focused session of
its own. Flagged to the user rather than silently fixed or ignored;
not touched this session since it's outside policy-loading's scope.

## Tools registered, now forwarding to real backends

`drive_list_files`, `drive_read_file`, `drive_share_file`,
`slack_post_message`, `slack_read_dm_history` -- matching the project
scope's own real policy examples (read vs. share on Drive, post vs. DM
history read on Slack), not generic placeholders. As of session 2,
each handler is thin glue calling into `backends/drive.py` or
`backends/slack.py`, which hold the real, differently-shaped
outgoing-auth logic per backend.

## Forwarding architecture (session 2)

- **`backends/` package**: `drive.py` and `slack.py`, each exposing
  plain async functions (`list_files`, `post_message`, etc.) that make
  the real outgoing API call and raise `BackendForwardingError` (or the
  more specific `DriveTokenRefreshError`) on any failure. Deliberately
  a thin, non-shared-implementation pattern: Slack uses a static bot
  token via `slack_sdk`'s `AsyncWebClient` (no refresh cycle needed);
  Drive needs a real 3-legged OAuth refresh cycle (personal Gmail
  account, no Workspace domain-wide-delegation path available), done
  with direct `httpx2` calls against Drive's REST API and Google's
  OAuth token endpoint rather than `google-api-python-client`, matching
  this portfolio's general preference for direct API calls over a
  heavy SDK layer. A thin shared interface (both modules expose the
  same "async function per tool, raises on failure" shape) is as far
  as the sharing goes -- the auth internals are genuinely different and
  aren't forced into one implementation.
- **Drive's token cache**: a local JSON file at
  `ZTMCP_DRIVE_TOKEN_CACHE_PATH` (an *absolute* path, deliberately --
  a relative path resolves against whatever directory the process
  happens to be started from, which won't match once this runs under
  systemd with its own `WorkingDirectory`), holding the long-lived
  refresh token (from the one-time interactive consent flow,
  `scripts/drive_oauth_setup.py`) plus the short-lived access token,
  refreshed and rewritten in place as needed.
- **Fresh credentials, not reused ones**: a fresh Slack app and a
  fresh, dedicated GCP project, not Sentinel's production Slack bot or
  an existing MIG/Sentinel GCP project. For Slack this is a documented
  finding, not a guess -- Sentinel's real `manifest.yml` grants only
  `chat:write`/`commands`, nothing covering `slack_read_dm_history`,
  and reusing it would mean modifying an unrelated production app's
  scopes for this project's sake. Same separate-identity-boundary
  reasoning extends to Drive's GCP project.
- **Enforcement + audit still centralized in `middleware.py`**: the
  `tools/call`-allowed branch now wraps `call_next(ctx)` in a
  try/except. A real backend failure is caught there -- the one place
  that already awaits `call_next()` -- and logged as `decision=
  "forwarding_error"`, a value kept **distinct from `"denied"`** in
  `AuditEvent` (see `audit.py`): a policy denial and an operational
  backend failure are different event types, which non-negotiable #4's
  eventual correlation work needs to be able to tell apart. A Drive
  token-*refresh* failure (as opposed to a single call failing after a
  successful refresh) gets its own distinguishable reason prefix
  (`drive_token_refresh_failed`), since it means the whole Drive
  integration is down pending re-consent, not that one call happened
  to error -- a different operational story worth being able to find
  in the log without falling back to full-text search.
- **No raw exception detail reaches the caller**: the audit log gets
  the full detail (`repr()` of the real exception, backend error
  text); the MCP response handed back to the calling agent is always
  the same generic, non-leaky message
  (`_GENERIC_FORWARDING_ERROR_MESSAGE` in `middleware.py`) regardless
  of what actually failed.
- **`identity.py` unchanged, no overlap**: it remains the *incoming*
  half (agent -> gateway); `backends/` is the *outgoing* half (gateway
  -> Drive/Slack). No shared state, no duplicated auth logic between
  the two -- confirmed deliberately before writing any of this, per
  the explicit flag raised at the start of this session.

## What's proven live, not assumed

Session 1: real Claude Code (`claude mcp add --transport http`, then
`claude mcp list`/`get`) connected to a real running instance of this
gateway over the real Streamable HTTP transport with a real bearer
token, and its real `initialize`/`tools/list`/`subscriptions/listen`
traffic was captured in the real audit log with the correct resolved
identity (`claude-code`). A second, direct proof using the official
`mcp` Python client SDK against the same live server confirmed the real
`tools/call` deny path both ways: an authenticated identity with no
allow-list entry, and no bearer token at all -- both denied, both
logged, matching the code's own stated reasons exactly, not a
best-effort match.

Not yet proven: a `tools/call` attempt triggered by Claude Code's own
in-conversation tool-invocation UI, specifically. This session's own
tool list was fixed at conversation start (confirmed via `ToolSearch`
returning no results for the newly-registered tools), so it can't pick
up a server added mid-session -- a real client-side constraint, not a
gateway bug. A fresh session (this project's very next one) would see
it immediately.

## Deployment: persistent systemd service (session 3)

`deploy/zero-trust-mcp.service`, modeled directly on the portfolio's
real precedent for an always-on Python daemon --
`/etc/systemd/system/okta-poller.service` -- not MIG's oneshot+timer
units, which are periodic jobs and structurally the wrong shape for
"must stay up and listening." System-level (not user-level), `Type=
simple`, `User=`/`Group=user`, the venv's absolute `python3`
invoked directly (systemd doesn't run through a login shell, so venv
activation scripts don't apply), `Restart=on-failure`/`RestartSec=10s`
(deliberately not `always` -- a clean, deliberate exit should stay
stopped, only a real crash should come back automatically),
`StandardOutput=`/`StandardError=journal`, hardened from the start
(`NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=`
scoped to exactly the two paths the process writes to -- confirmed by
grepping every `open(...,"w")`/`os.makedirs` call in `src/` before
writing the unit, not assumed).

**Real secrets file location, discovered live, not assumed**:
`EnvironmentFile=/etc/zero-trust-mcp.env` (root:root, mode 600) -- NOT
a repo-root `.env`. The first live start attempt failed with `Failed to
load environment files: Permission denied`; `ausearch -m avc` showed a
real SELinux AVC denial, not a Unix-permission problem: `EnvironmentFile=`
is read by PID1 itself (SELinux domain `init_t`) before the process is
forked/exec'd as `User=`, and a file under a user's home directory is
labeled `user_home_t` by default, which `init_t`'s targeted policy
denies reading. Anything created directly under `/etc/` gets `etc_t`
automatically, which `init_t` can read -- the same reason
`/etc/sysconfig/*` is the standard RHEL convention for exactly this.
Since PID1/root does the reading (not the `User=user` child, which
never touches this file itself -- it just inherits the already-parsed
environment), `root:root 600` is correct and tighter than the
originally-planned `user:user 600`.

**Log rotation**: `deploy/zero-trust-mcp.logrotate` for
`logs/audit.jsonl` (size-capped at 10M, 5 rotations, compressed). Safe
as a plain rename-and-recreate rotation (no `copytruncate` needed)
because `AuditLogger.record()` reopens the file by path on every write
rather than holding a long-lived handle. Motivated by a live example of
the failure mode being avoided: `/opt/okta-poller/logs/okta-events.log`
is already 88MB+ with no rotation configured anywhere on this host.
journald's own compiled-in auto-vacuum (no `SystemMaxUse=` override
present in `journald.conf`, confirmed via `journalctl --disk-usage`
showing ~10MB total) is relied on as-is for stdout/stderr -- no
additional config needed there.

**Network exposure**: unchanged and confirmed under systemd --
`ZTMCP_HOST` still defaults to `127.0.0.1`; `ss -tlnp` after a real
start showed the process listening only on `127.0.0.1:8787`, never
`0.0.0.0`.

**Proven live** (this session, using `deploy/zero-trust-mcp.service`
installed to `/etc/systemd/system/`): `systemctl start` -> real
`✔ Connected` via `claude mcp add --transport http`/`list` against the
systemd-managed process; the real `tools/call` deny path exercised via
the official `mcp` client SDK (same pattern as session 1, since this
session's own tool list still predates the mid-session registration)
landed correctly in the real audit log; a real `sudo kill -9` on the
main PID, confirmed `Restart=on-failure` brought the service back
(`Active: active (running)` with a new PID) within `RestartSec=10s`,
and a fresh client session against the restarted process both
re-connected cleanly (no stuck/ambiguous state -- a fresh `initialize`
handshake, not a hang) and was still correctly denied by default,
proving non-negotiable #1 holds across a real crash+restart, not just
in theory. `sudo logrotate --debug` confirmed the rotation config
parses and correctly evaluates the size threshold. Finished with a
clean `claude mcp remove`, `systemctl stop`, and `systemctl disable` --
nothing left auto-starting on next boot for this still-v1 unit file.

## Non-negotiable #4: compounds with CIEM/MIG findings (session 4)

`src/zero_trust_mcp/findings.py` -- exporter only, no joiner (see
tradeoff below), same real-vs-blocked honesty ciem-engine's own MIG
correlation session used.

**What a zero-trust-mcp "finding" is, and why not raw audit rows**: a
single `denied` audit event is deny-by-default working correctly, not
evidence of anything wrong -- mapping every denial 1:1 onto a finding
would misrepresent normal operation as a security finding. The real
signal is a *pattern*: `detect_repeated_denials()` groups real audit
events by `(identity, tool_name)`, counts `denied` events (never
`forwarding_error` -- that's an operational/backend-health signal, not
an over-privilege one, and deliberately out of scope for this
non-negotiable) within a fixed `window_days` lookback (default 7,
inclusive lower bound -- undecayed, not a rolling/sliding scan; a
rate-based "N within any span" version would be the more expressive
long-term evolution of this but needs a sliding-window scan, not built
this session), and emits one `ZeroTrustFinding` per pair whose count
meets `threshold` (default 3). Both defaults are documented,
deliberately simple, not empirically tuned -- same spirit as
ciem-engine's `COMBINED_CONFIDENCE_BOOST`.

**Identity overlap -- checked empirically, confirmed zero, same wall
ciem-engine already hit**: zero-trust-mcp's only real identity today is
`claude-code` (session 1's static bearer-token map). Checked directly
against MIG's real `config/identity_map.json` (`admin-user`,
`guest-eve`, `guest-frank`, `orphan-drift-user`, `orphan-svc`) and
identity-fixtures' real roster/identity-map CSVs (500 EMP-numbered
employees + service accounts) -- `claude-code` appears in neither.
Real end-to-end correlation is blocked on the same identity-population
reconciliation gap ciem-engine's `BUILD_LOG.md` (session 10) already
documented honestly, not a new gap and not worked around here.

**Schema: reuse the shape, not the code**. This portfolio's real
interop mechanism between these repos is a shared JSONL row shape
feeding sibling Glue tables (confirmed by reading ciem-engine's
`correlation/mig_correlation.py` docstring and MIG's
`scripts/s3_ingest.py::export_to_shared_lake()` directly) -- never a
shared Python import; `iam-auditor-ai` (P4) got its own sibling table
rather than importing ciem-engine's `Finding` for exactly this reason.
`ZeroTrustFinding` is therefore a small, local dataclass (not an
import of `ciem_engine.findings.Finding`), and `to_shared_lake_record()`
produces the identical top-level row shape ciem-engine's does:

| field | zero-trust-mcp's real content |
|---|---|
| `run_timestamp` | caller-supplied ISO timestamp for the detection run (not per-finding) |
| `finding_id` | `f"{identity}:{finding_type}:{tool_name}"`, e.g. `claude-code:repeated_denied_tool_access:drive_list_files` |
| `finding_type` | plain string, currently only ever `"repeated_denied_tool_access"` -- not an import of `ciem_engine.findings.FindingType` |
| `identity` | **the literal join key**: the bearer-token-resolved agent identity string from `identity.py`'s `resolve_identity()` -- e.g. `"claude-code"`. Any future correlation work joins on this value against MIG's `identity` / ciem-engine's `identity_id` columns. Confirmed zero real overlap today (above) -- this is a statement of the join key's shape and meaning, not a claim that it currently matches anything. |
| `detail` | producer-specific, same established precedent as MIG-vs-ciem-engine already having different `detail` shapes: `{tool_name, denial_count, confidence, rationale, verified_safe}` |
| `remediated` | always `0` -- no remediation mechanism exists here, kept as a real column so a future cross-table `UNION` query doesn't need a schema-shape special case, same reasoning ciem-engine used for its own `remediated` |

`confidence` inside `detail` is always `None`, never fabricated -- a
denial count is a real, computed number, not a probabilistic
confidence score. Same trap ciem-engine's `SHADOWED_GRANT` finding type
and its `CorrelatedFinding.combined_confidence` bug already
documented; `verified_safe` is always `False` for the same
always-the-same-default-for-UNION-compatibility reason as `remediated`.

**Which side owns the join -- exporter only, no joiner, and why**:
ciem-engine's `correlate_with_mig_findings()` is explicitly a
stand-in for a not-yet-existing Athena join (no live shared Glue table
for ciem-engine exists yet either), and its actual join logic is
already generic -- it groups by `row["identity"]`/`row["finding_type"]`
on any correctly-shaped `list[dict]`, nothing MIG-specific about the
mechanism itself. Since zero-trust-mcp would hit the exact same
zero-overlap wall a new joiner would just re-document, building a
second, duplicate in-process joiner here would be pure duplication for
a correlation that's blocked on the same root cause regardless of
which side implements it. zero-trust-mcp is an exporter only this
session: real output in the compatible shape, proven correct against
its own real audit-event shape, leaving the actual join to the
existing mechanism (or a future shared Athena query across sibling
tables) once real overlapping identity data exists to join against.

**Tests**: `tests/test_findings.py` -- threshold boundary (below/at/
above), `forwarding_error`/`allowed` events never counted, independent
`(identity, tool_name)` pairs, window boundary (exactly at cutoff
included, just inside included, just outside excluded, old-vs-recent
split correctly), custom `threshold`/`window_days` honored,
`confidence` always `None`, `verified_safe` defaults `False`,
`to_shared_lake_record()` shape. `python -m pytest tests/ -q` ->
**53 passed** (38 prior + 15 new).

**Explicitly not built**: a zero-trust-mcp-side joiner; live
Athena/Glue provisioning for a future `okta_siem_db.zero_trust_mcp_findings`
sibling table; any change to `identity.py`/`policy.py`.

## Deferred to a later session

A real allow-list policy file format (still a plain Python dict). Real
forwarding itself (session 2) is built and unit-tested against fakes;
the real Drive/Slack live proofs specifically are still deferred,
pending the real interactive Slack app creation and GCP project/
OAuth-client registration + consent flow (`scripts/drive_oauth_setup.py`)
that only Renee can complete. Real end-to-end correlation for
non-negotiable #4, pending the identity-population reconciliation
decision described above.
