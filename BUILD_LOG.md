# Build Log — zero-trust-mcp

Chronological record of the real build process. See `docs/ARCHITECTURE.md`
for the technical design and `HANDOFF.md` for full session-by-session
continuity notes (host-specific, gitignored, not shipped).

## Session 1 (2026-09-16) — Repo scaffold, context-management design, minimal deny-by-default proxy

Real investigation before writing any code:

- `pam-sim`'s "Agent Injector" is HashiCorp Vault's own Kubernetes Agent
  Injector (a mutating admission webhook) — mechanism doesn't transfer
  to MCP, but the conceptual pattern (intercept → decide → forward/deny)
  and one concrete lesson (`pam-sim` correcting `failurePolicy: Ignore →
  Fail`, a policy gate must fail closed) do.
- Claude Code's existing Drive/Slack MCP connectors are `claude.ai
  config`-scoped (account-level), not locally redirectable — confirmed
  via `claude mcp get`. zero-trust-mcp has to be added as its own,
  separate MCP server entry; forwarding an approved call to the real
  backend needs its own OAuth credentials, deferred past this session.
- Installed the real official `mcp` Python SDK (v2.2.0) and read its
  actual source (`mcp/server/context.py`, `mcp/server/runner.py`,
  `mcp/server/mcpserver/server.py`) rather than guessing at the API:
  `ServerMiddleware` wraps every inbound request centrally,
  `authenticated_principal`/the raw `Authorization` header give real
  per-request identity resolution, `Mcp-Session-Id` session correlation
  is handled natively. The SDK's full `TokenVerifier`/`AuthSettings`
  subsystem requires real OAuth issuer/resource-server config the moment
  it's used — too much machinery for one static pre-shared token, so
  identity resolution is a small custom module instead.
- Deployment requirement ("must stay up and listening") settled the
  transport question: Streamable HTTP, not stdio.

Built: `audit.py` (real JSON-Lines audit trail), `identity.py` (bearer
token → real agent identity), `policy.py` (deny-by-default allow-list,
genuinely empty for v1), `middleware.py` (the single enforcement +
audit point, `tools/call`-scoped), `tools.py` (5 real Drive/Slack tool
schemas matching the project's own real policy examples — read vs.
share, post vs. DM-history-read — each an honest `NotImplementedError`
stub, not a fabricated response), `server.py` (assembly + Streamable
HTTP entrypoint).

Tests: 21 passing (`tests/test_audit.py`, `test_identity.py`,
`test_policy.py`, `test_middleware.py`) — pure logic, no live server
needed.

**Proven live, not assumed**: started the real gateway process, added
it to Claude Code via `claude mcp add --transport http` with a real
generated bearer token. `claude mcp list`/`get` showed a genuine
Connected session — its real `initialize`/`tools/list`/
`subscriptions/listen` traffic landed in the real audit log with the
correct resolved identity. Separately, using the official `mcp` Python
client SDK against the same live server, proved the real `tools/call`
deny path both ways: an authenticated identity with no allow-list entry,
and no bearer token at all — both denied, both logged, reasons matching
the code exactly.

**Not yet proven**: a `tools/call` triggered by this session's own
in-conversation tool UI specifically — its tool list was fixed at
conversation start (confirmed via `ToolSearch` finding nothing for the
newly-registered tools), a real client-side constraint, not a gateway
bug. A fresh session picks this up immediately — natural first step of
session 2.

Full findings, design reasoning, and open items: `HANDOFF.md`, session 1.

## Session 2 (2026-09-17) — OAuth forwarding architecture, built and unit-tested against fakes

Real investigation before writing any code:

- Read Sentinel's actual `slack_bot/manifest.yml`: its bot scopes are
  only `chat:write`/`commands`, nothing covering
  `slack_read_dm_history`. Settled the reuse-vs-fresh-app question with
  a real fact, not a guess -- reusing it would mean modifying an
  unrelated production app's scopes; a fresh, purpose-scoped Slack app
  costs a couple of minutes and matches this portfolio's existing
  separate-identity-boundary discipline.
- Confirmed the target Google account is personal Gmail, not Workspace
  -- rules out service-account domain-wide delegation, so Drive needs
  real 3-legged user OAuth. Checked `gcloud alpha iap oauth-clients`
  and confirmed no general-purpose OAuth-client-creation CLI path
  exists -- registration and the one-time consent flow are unavoidably
  manual, Cloud-Console steps.
- Noted this host is normally reached over VS Code Remote-SSH, not a
  local GUI browser -- ruled out the "automatic" loopback-server OAuth
  flow in favor of a manual copy-paste authorization-code flow, which
  works regardless of where the browser actually is.
- Confirmed `identity.py` (incoming agent -> gateway auth) and the new
  backend OAuth logic (outgoing gateway -> Drive/Slack auth) share no
  state and solve different problems -- no conflict/duplication.

Built:

- `src/zero_trust_mcp/backends/` -- `drive.py` (real 3-legged OAuth
  refresh against Google's token endpoint + Drive REST API via
  `httpx2`, with a local JSON token cache at an absolute path,
  `ZTMCP_DRIVE_TOKEN_CACHE_PATH`) and `slack.py` (static bot token via
  `slack_sdk`'s `AsyncWebClient`, no refresh needed). Both raise a
  shared `BackendForwardingError` on failure; Drive also has a more
  specific `DriveTokenRefreshError` for when the *refresh* itself
  fails (integration-wide outage) as opposed to a single call failing.
  Both set an explicit 10-second timeout on every outgoing call, so a
  hang can't silently defeat real-time enforcement.
- `tools.py`'s handlers now call into `backends/` instead of raising
  `NotImplementedError`.
- `middleware.py`'s allowed-call path now wraps `call_next()` in a
  try/except: success logs `decision="allowed"` (only after the real
  outcome is known), a `DriveTokenRefreshError` logs
  `decision="forwarding_error"` with a `drive_token_refresh_failed`-
  prefixed reason, any other exception logs the same decision value
  with a generic `forwarding_failed:` prefix. `forwarding_error` is a
  new, distinct `AuditEvent.decision` value -- deliberately not
  conflated with `denied`, so a policy denial and an operational
  backend failure stay separately queryable (non-negotiable #4's
  eventual correlation work needs this distinction). The caller always
  gets back the same generic, non-leaky error message; full failure
  detail goes only to the audit log.
- `scripts/drive_oauth_setup.py` -- the one-time interactive consent
  script (manual copy-paste flow) that populates the token cache
  `backends/drive.py` reads from. Not run this session.
- `.env.example` gained `ZTMCP_SLACK_BOT_TOKEN`,
  `ZTMCP_DRIVE_CLIENT_ID`/`_CLIENT_SECRET`/`_TOKEN_CACHE_PATH` (the
  last documented as required-absolute, with the systemd
  `WorkingDirectory` reasoning spelled out even though systemd isn't
  built yet). `secrets/` added to `.gitignore`.

Tests: 38 passing (17 new -- `test_backends_slack.py`,
`test_backends_drive.py`, plus two new `test_middleware.py` cases
covering the `forwarding_error` path and the Drive-refresh-failure
distinguishable reason). All against fakes (a fake `AsyncWebClient`, a
fake `httpx2.AsyncClient`) -- no real Slack/Drive credentials exist
yet, so no live call was made this session.

**Not yet proven live** -- deliberately deferred to session 3, by
explicit decision this session: a real Slack message actually posted
through the gateway, and a real Drive API call actually returning real
data. Both need real, interactive setup only Renee can do (a fresh
Slack app at `api.slack.com/apps`; a fresh GCP project, OAuth client
registration, and `scripts/drive_oauth_setup.py`'s consent flow for
Drive) that didn't happen this session.

Full findings, design reasoning, and the six mid-session design
refinements: `HANDOFF.md`, session 2.

## Session 3 (2026-09-17) — Persistent systemd service, live-proven including restart/reconnect

Real investigation before writing any unit file:

- Read MIG's actual units (`mcig-reconcile`, `mcig-heartbeat`,
  `iam-auditor-scan`) -- all user-level, `Type=oneshot` + `.timer`
  pairs, the wrong shape for "must stay up and listening." The real
  precedent is `/etc/systemd/system/okta-poller.service` -- a genuine
  always-on daemon, confirmed live (`Active: active (running)` for 2
  days). Modeled the new unit directly on it: `Type=simple`, system-
  level, `User=`/`Group=<user>`, absolute venv `python3`,
  `Restart=on-failure`/`RestartSec=10s` (not `always`), journald
  logging, `NoNewPrivileges=true` + `ProtectSystem=strict` +
  `ReadWritePaths=` built in from the start rather than added after
  the fact (`okta-poller.service.pre-hardening.bak` shows it wasn't,
  originally).
- Grepped every `open(...,"w")`/`os.makedirs` call in `src/` before
  deciding `ReadWritePaths=` -- exactly two real write targets:
  `logs/audit.jsonl` and `secrets/drive_token_cache.json`, both under
  the repo root, nothing needed moving.
- Confirmed no other relative-path default exists besides the one
  already flagged (`ZTMCP_AUDIT_LOG_PATH`'s `"logs/audit.jsonl"`
  fallback in `server.py`) -- fixed by documenting/using an absolute
  path, same discipline as `ZTMCP_DRIVE_TOKEN_CACHE_PATH`.
- Confirmed no in-code dotenv loading exists anywhere -- `EnvironmentFile=`
  needs no code changes to work with the existing `os.environ.get()`
  pattern.
- Confirmed `okta-poller`/`iam-auditor-scan` unit files are mode 644
  (world-readable) -- fine for their non-secret values, not a pattern
  to copy for a unit that needs to reference a file with a real Slack
  bot token and Drive client secret in it.
- Confirmed via `journalctl --disk-usage` and `journald.conf` that
  journald's default auto-vacuum is already keeping usage small (~10MB)
  with no explicit override present -- no extra config needed there.
  Confirmed via a live, un-rotated 88MB+ example already in this
  portfolio (`okta-poller`'s own log) that the audit log needed an
  explicit rotation policy, and confirmed `AuditLogger.record()`
  reopens its file by path on every write (no long-lived handle), so a
  plain rename-based `logrotate` rotation is safe with no
  `copytruncate`.

Built: `deploy/zero-trust-mcp.service` (system-level unit),
`deploy/zero-trust-mcp.logrotate`. Created `secrets/` (mode 700).
Updated `.env.example` for the absolute-path `ZTMCP_AUDIT_LOG_PATH`
and to document the real secrets file's actual location.

**A real design correction, found live, not assumed**: the first
`systemctl start` failed -- `Failed to load environment files:
Permission denied`. Not a Unix-permission bug: `ausearch -m avc` showed
a genuine SELinux AVC denial (`init_t` denied reading a `user_home_t`
file). `EnvironmentFile=` is read by PID1 itself, before the process is
forked as `User=<user>` -- a file under a user's home directory can't
be read by `init_t`'s policy no matter its Unix permissions. Fixed by
moving the real secrets file to `/etc/zero-trust-mcp.env` (root:root,
mode 600 -- tighter than the originally-planned `<user>:<user>`,
since PID1/root is the only reader), which gets `etc_t` automatically
just by living under `/etc/` -- the same reason `/etc/sysconfig/*` is
the standard RHEL pattern. No code changes needed; only the unit file
and `.env.example`'s documentation changed.

**Real test results**: `python -m pytest tests/ -q` -> **38 passed**
(no test changes this session -- this was a deployment-layer session,
not an application-logic one).

**Proven live, not assumed**:
1. `sudo systemctl start zero-trust-mcp.service` -> `active (running)`,
   process owned by `<user>` (not root), listening only on
   `127.0.0.1:8787` (`ss -tlnp` confirmed) -- non-negotiable network
   exposure requirement held under systemd, not just in code.
2. `claude mcp add --transport http` + `claude mcp list`/`get` ->
   real `✔ Connected` against the systemd-managed process.
3. The real `tools/call` deny path, exercised via the official `mcp`
   client SDK directly (this session's own tool list still predates
   the mid-session registration, the same limitation session 1 found)
   -- both denial modes (no allow-list entry; no token at all) worked
   and landed in the real audit log with the exact expected reasons.
4. `sudo kill -9` on the real main PID -> `Restart=on-failure` brought
   the service back automatically within `RestartSec=10s` (confirmed
   new PID, confirmed re-listening). A fresh client session against
   the restarted process reconnected cleanly (a normal fresh
   `initialize` handshake, not a hang or stuck state) and was still
   correctly denied by default -- non-negotiable #1 confirmed to hold
   across a real crash+restart, not just by inspection of the source.
5. `sudo logrotate --debug` confirmed the rotation config parses
   correctly and evaluates the size threshold as expected.
6. Cleaned up: `claude mcp remove`, `sudo systemctl stop`, `sudo
   systemctl disable` -- confirmed `inactive`/`disabled` afterward, so
   nothing auto-starts on next boot for this still-v1 unit file.

**Sudo commands run this session** (a clean record, as requested):
`cp` (unit file + logrotate config into `/etc/`), `chown`/`chmod` on
`/etc/zero-trust-mcp.env`, `systemctl daemon-reload`, `systemctl
enable`, `systemctl start` (twice -- first attempt failed on the
SELinux issue above), `kill -9` on the main PID, `systemctl status`
(read-only), `systemctl stop`, `systemctl disable`, `logrotate
--debug` (read-only/dry-run), `ausearch`/`journalctl` (read-only,
investigation).

Full findings, design reasoning, and the real SELinux correction:
`HANDOFF.md`, session 3.

## Session 4 (2026-09-17) — Non-negotiable #4, exporter built and tested, real correlation honestly blocked

Real investigation before writing any code, following ciem-engine's own
MIG-correlation session (`findings/types.py`,
`correlation/mig_correlation.py`, `BUILD_LOG.md` session 10) as prior
art rather than reinventing:

- **Identity overlap, checked empirically**: zero-trust-mcp's only real
  identity (`claude-code`) checked directly against MIG's real
  `config/identity_map.json` and identity-fixtures' real roster/
  identity-map CSVs -- zero overlap on both, confirmed with `grep`, not
  assumed. Same wall ciem-engine's own session already hit and
  documented.
- **Finding granularity**: a single `denied` audit event is
  deny-by-default working correctly, not a finding -- the real signal
  is a pattern (an identity repeatedly denied the same tool), not a
  raw per-event record.
- **Schema reuse without a shared import**: this portfolio's real
  interop mechanism between these repos is a shared JSONL row shape
  feeding sibling Glue tables, never a shared Python import (confirmed
  by reading `mig_correlation.py`'s own docstring and MIG's
  `s3_ingest.py::export_to_shared_lake()` directly) -- `iam-auditor-ai`
  got its own sibling table for exactly this reason. Built a local
  dataclass producing ciem-engine's identical top-level row shape
  rather than importing `ciem_engine.findings.Finding`.
- **Which side owns the join**: ciem-engine's `correlate_with_mig_findings()`
  is a generic, already-working stand-in for a not-yet-existing Athena
  join -- building a second, duplicate in-process joiner in
  zero-trust-mcp would just re-hit and re-document the same
  zero-overlap wall. Built as an exporter only, no joiner.
- **The `combined_confidence` trap, watched for explicitly**: a denial
  count is a real, computed number, not a probabilistic confidence
  score -- `confidence` stays `None`, always, never fabricated to
  satisfy the field's type.

Built: `src/zero_trust_mcp/findings.py` -- `ZeroTrustFinding`,
`detect_repeated_denials(audit_events, threshold=3, window_days=7)`
(both defaults documented, deliberately simple, not empirically
tuned), `to_shared_lake_record()`. The `window_days` fixed lookback
(added per explicit instruction, replacing an unbounded-history count
in the originally proposed scope) excludes denials older than the
window entirely rather than down-weighting them -- a rate-based
"N within any rolling span" version is documented as the more
expressive long-term evolution, deliberately not built this session.

Tests: `tests/test_findings.py` -- 15 new tests covering threshold
boundaries, `forwarding_error`/`allowed` exclusion, independent
identity/tool pairs, the window boundary (exactly-at/just-inside/
just-outside/old-vs-recent-split), custom threshold/window overrides,
`confidence` always `None`, `verified_safe` defaults `False`,
`to_shared_lake_record()`'s exact shape. `python -m pytest tests/ -q`
-> **53 passed** (38 prior + 15 new).

Documented in `docs/ARCHITECTURE.md`: the full non-negotiable #4
section, including an explicit table of every top-level shared-lake
field and what zero-trust-mcp puts in it -- in particular, `identity`
is spelled out as the literal join key (the bearer-token-resolved
agent identity string from `identity.py`), not left to be inferred
only by reading code.

**Not built, honestly** (matching ciem-engine's own precedent for this
exact situation): live Athena/Glue provisioning for a
`zero_trust_mcp_findings` sibling table; a zero-trust-mcp-side joiner;
real end-to-end correlation against actual MIG/ciem-engine output --
blocked on the same identity-population reconciliation gap ciem-engine
already documented, not faked or worked around here.

Full findings and design reasoning: `HANDOFF.md`, session 4.

## Session 5 (2026-09-17) — Real loadable policy file, fail-closed, live-proven; a real audit-accuracy bug found and flagged

Real investigation before writing any code:

- Checked `tools.py`'s 5 registered schemas for the minimum real
  granularity needed: `(identity, tool_name) -> bool`. One real,
  meaningfully-different-risk parameter exists (`drive_share_file`'s
  `role`), but no stated real policy example needs parameter-level
  constraints -- stayed tool-level for v1, flagged the gap directly in
  the policy file itself, not just in docs.
- Checked this portfolio's real config-format precedent rather than
  picking one by default: YAML is exclusively IaC here, TOML is
  exclusively `pyproject.toml`; JSON has real, direct precedent for
  hand-edited policy config (MIG's `identity_map.json`,
  `iam-auditor-ai/iam-auditor-policy.json`,
  `grc-access-ai/grc-platform-policy.json`).
- Confirmed live, not assumed, that the policy file needs no
  `ReadWritePaths=` change: `ps -Z` on the real running process showed
  `unconfined_service_t`, not the `init_t` domain that blocked
  `EnvironmentFile=` in session 3 -- a child-process file read hits no
  equivalent SELinux denial.
- Decided whole-file-reject over per-entry validation, explicitly:
  per-entry tolerance would silently drop a bad entry into a state
  indistinguishable from normal deny-by-default, which could mask a
  real bug indefinitely. Whole-file-reject is loud and unambiguous --
  same "fail closed" lesson as `pam-sim`'s `failurePolicy` correction,
  applied to loading now, not just enforcement.
- Confirmed policy-file identity strings are symbolic role names
  (`identity.py`'s `resolve_identity()` returns the human-chosen label
  *value*, never the token), before treating the file as safe to
  commit like MIG's `identity_map.json`.

Built: `policy.py` gained `load_policy(path, known_tool_names)` --
whole-file fail-closed to `{}` on any problem (missing file, invalid
JSON, wrong shape, unknown tool name), every failure logged via
`logging.critical()` with a fixed `"CRITICAL: policy load failed"`
prefix. `tools.py` gained `REGISTERED_TOOL_NAMES` for the unknown-tool
check. `server.py` calls `load_policy()` once at `build_server()` time.
`policy/allowlist.json` -- real, committed starter policy (`claude-code`
-> `drive_list_files`/`drive_read_file`), with a `"_notes"` reserved
key flagging the `drive_share_file.role` gap inline. `.env.example`
gained `ZTMCP_POLICY_PATH` (absolute-path documented, same discipline
as the other two paths). No hot-reload, no `AuditLogger` integration
for policy loads (a startup/lifecycle event, not a per-request one --
goes to journald instead, same channel as uvicorn's own startup lines).

Tests: 12 new (`test_policy.py` -- valid file, reserved-key handling,
missing file, malformed JSON, non-object top level, wrong entry shape,
non-string element, unknown-tool-name whole-file-reject, valid-file-
logs-nothing, the real committed file loading cleanly;
`test_server.py` -- `build_server()` doesn't crash on a bad policy
path and correctly ends up denying everything). `python -m pytest
tests/ -q` -> **65 passed** (53 prior + 12 new).

**Proven live, both directions, each through a real restart** (see
`docs/ARCHITECTURE.md` for full detail): real good file -> allowed/
denied outcomes correct, persisted across a restart; deliberately
corrupted file -> real `CRITICAL` line in `journalctl`, real deny-all
confirmed via client SDK, **restarted a second time with the same
corruption still in place** (the explicit addition to this session's
scope) -> `CRITICAL` fired again fresh, deny-all reconfirmed -- no
stale-cache bug on re-invocation; restored the good file, clean
recovery confirmed. Clean `systemctl stop`/`disable` teardown.

**A real, unplanned bug found live during this proof, flagged not
fixed**: the audit log for a real, policy-allowed `drive_list_files`
call recorded `decision: "allowed", reason: "...forwarded
successfully"` even though the actual result was a real backend
failure (`is_error=True`, no Drive credentials configured). The `mcp`
SDK's own tool-invocation wrapper appears to catch a handler's raised
exception *before* `ZeroTrustMiddleware`'s `try/except` around
`call_next()` ever sees it -- `call_next()` returns normally, so
middleware logs `"allowed"` unconditionally. Session 2's
`forwarding_error` unit tests never caught this because their fake
`call_next` directly raises, unlike the real SDK. `forwarding_error`
may not be reachable in the live system as currently wired -- a real
audit-trail-accuracy gap worth its own focused session. Not touched
here; outside this session's scope.

Full findings and design reasoning: `HANDOFF.md`, session 5.

## Session 6 (2026-09-17) — Fixed the forwarding_error reachability bug, found a second instance of the same bug class while fixing it

Real investigation before writing any code -- read the actual
installed `mcp` SDK source (not from memory):

- `ToolManager.call_tool()` has no try/except. `Tool.run()`
  (`mcp/server/mcpserver/tools/base.py`) catches a handler's exception
  but re-raises it (as `ToolError`/`UnexpectedToolError`) -- still
  raised, not swallowed. The actual swallowing is one level up, in
  `MCPServer._handle_call_tool()` (`server.py`) -- the real registered
  `tools/call` handler, which sits *below* `ZeroTrustMiddleware` and
  has its own unconditional `except Exception: return
  CallToolResult(..., is_error=True)`, never re-raising. Session 5's
  hypothesis confirmed and precisely located.
- Blast radius checked piece by piece: the backend-level timeout catch
  was always correct and unaffected; the generic caller-facing message
  was already true but by SDK accident (`UnexpectedToolError`'s own
  hardcoded text), not by our own design; `DriveTokenRefreshError`'s
  distinguishable signature was a real, live gap (unreachable dead
  code); the deny path is unaffected (confirmed by reading the code
  structure -- the deny branch never calls `call_next()` at all);
  `findings.py`'s `detect_repeated_denials()` is unaffected (a
  misrecorded `"allowed"` row is excluded the same way a correct
  `"forwarding_error"` row would have been).
- Confirmed live that a tool handler can accept an injected `ctx:
  Context` parameter (`t.context_kwarg` on the registered `Tool`
  objects) and that `Context.headers`/`Context.request_id` expose the
  same data `middleware.py` already uses -- and that a handler
  returning a `CallToolResult` object directly passes through
  `FuncMetadata.convert_result()` unchanged.

Built:

- `src/zero_trust_mcp/forwarding.py` (new) -- `run_forwarding_call()`,
  the one shared function every real tool handler routes through
  (rather than five independent try/except blocks). Catches
  `DriveTokenRefreshError` and `BackendForwardingError` with their
  existing distinguishing reasons, plus a bare `except Exception` for
  anything unanticipated (logged as `"unexpected_error: ..."`, still
  audited, never silently allowed through).
- `tools.py` -- all 5 handlers now accept `ctx: Context` and route
  through `run_forwarding_call()`. `register_tools()` now takes the
  same `AuditLogger` instance `server.py` passes to
  `ZeroTrustMiddleware` -- confirmed to be the literal same singleton
  via a dedicated test (`AuditLogger.__init__` spied, asserted called
  exactly once during `build_server()`), not two loggers pointed at
  the same path.
- `middleware.py` -- simplified: calls `call_next()`, logs `"allowed"`
  only if the result isn't an error. This IS a deliberate reversal of
  session 2's "middleware is the sole audit-writing point" principle,
  documented explicitly (module docstring, `tools.py`'s docstring, and
  `docs/ARCHITECTURE.md`) so a future session doesn't "fix" it back to
  the broken pattern without reading why.

**A second, humbling instance of the same bug class, caught only by
the live proof this fix's own unit tests were supposed to guarantee
against**: the first implementation's `if not getattr(result,
"is_error", False)` passed all 77 unit/integration tests -- including
tests written specifically to catch a double-logging bug -- and still
double-logged every allowed call against the real systemd-managed
process. Root cause: `ServerRunner._inner` (`mcp/server/runner.py`)
serializes the handler's `CallToolResult` into a plain wire dict
(`model_dump(by_alias=True, ...)`, wire key `isError`) *inside* the
middleware chain, before `call_next()` ever returns to middleware --
`result` is ordinarily a dict, never a `CallToolResult` object, so
`getattr(result, "is_error", False)` silently returned `False` every
time. The unit tests didn't catch it because their fake `call_next`
functions returned real `CallToolResult` objects directly -- the exact
same category of mistake session 2's tests made, one level deeper,
while fixing session 2's mistake. Fixed with `_result_is_error()`,
checking the dict/`isError` shape first and falling back to the
object/`is_error` attribute defensively. Re-verified live afterward.

**Real test results**: 77 passed (65 prior - 2 obsolete session-2
tests removed + 4 new `test_forwarding.py` + 5 new
`test_forwarding_integration.py` + 4 new/revised `test_middleware.py`
+ 1 new `test_server.py`). `test_forwarding_integration.py` wires a
real `ZeroTrustMiddleware` and a real `run_forwarding_call()` together
against one shared `AuditLogger` and asserts exactly one row for every
real outcome (success, `BackendForwardingError`,
`DriveTokenRefreshError`, an unanticipated exception, denial) -- not
just that the right row exists, but that no path produces zero or two.

**The general lesson, stated explicitly, not just the specific fix**:
a test double's return shape is not evidence about what the real
dependency actually returns -- a fake that compiles and returns
something plausible is still just an assumption about the SDK's
behavior until checked against a live run. This project's insistence
on a live proof every session, not a green test suite alone, is the
only reason this got caught before commit rather than shipped a
second time.

**Proven live, through the real systemd-managed process, after fixing
the second bug instance above** (see `docs/ARCHITECTURE.md` for full
detail): real generic `BackendForwardingError` (Drive) -> exactly one
`forwarding_error` row, no double-log, deliberate generic caller
message confirmed byte-for-byte; real `DriveTokenRefreshError` ->
exactly one row, prefix intact; real generic `BackendForwardingError`
via Slack (a different backend) -> exactly one row, confirming the fix
isn't Drive-specific; the genuinely-unanticipated-exception fallback,
initially covered only by unit/integration tests until caught as a gap
before commit -- a `ValueError` temporarily injected into
`backends/drive.py::list_files()` (reverted immediately after, `git
diff` confirmed clean) -> exactly one row, `unexpected_error` prefix,
no double-log; deny path re-confirmed unaffected (`drive_share_file`
still exactly one `denied` row, `call_next()` never invoked); real
success remains honestly blocked on the still-open Slack/Drive
credential gap (proven instead via the real, non-SDK-mocked
integration test). Real policy file restored, clean restart, clean
`systemctl stop`/`disable` teardown.

Full findings, the double-bug narrative, and design reasoning:
`HANDOFF.md`, session 6.

## Session 7 (2026-09-17) — Non-negotiable #4 caught up to identity-fixtures' real bridge/NHI registry

A prior status-review session confirmed session 4's exporter had gone
stale: identity-fixtures had since shipped a real, committed
`identity_bridge.json` (`load_identity_bridge()`) with a `nhi_registry`
section, and ciem-engine's own `to_shared_lake_record()` had gained an
optional `correlation_basis` keyword plus a real `resolve_nhi_identity()`
join path against it -- confirmed by reading both directly, not
assumed. `findings.py`'s `to_shared_lake_record()` still emitted the
pre-bridge row shape, and grepping this repo's `src/`/`tests/`/`docs/`
for `correlation_basis`/`declared_alias`/`load_identity_bridge` found
zero matches.

**Read cross-repo before changing anything (read-only, no edits to
either sibling repo)**: ciem-engine's `correlation/mig_correlation.py`
in full -- `to_shared_lake_record(finding, run_timestamp, *,
correlation_basis=None)` omits the key entirely when not given, since
ciem-engine's own `Finding` population spans multiple identity kinds
(direct fixture match, bridge-translated MIG identity, NHI
resolution); `resolve_nhi_identity()` and
`nhi_resolution_to_shared_lake_record()` are a structurally separate
path for the NHI case specifically, not folded into the MIG-identity
join. identity-fixtures' real `identity_bridge.json` read directly:
`nhi_registry.entries[0]` is exactly `claude-code`
(`principal_type: "ai_agent"`, `source_system: "zero-trust-mcp"`,
`source_of_truth_ref` -> this repo's own `policy/allowlist.json`).
Confirmed `findings.py`'s `ZeroTrustFinding.identity_id` is already the
literal bearer-token-resolved identity string (e.g. `"claude-code"`,
from `identity.py`'s `resolve_identity()`) -- already the exact same
value as the registry's `identity_name`, needing no adjustment to
become joinable.

**Built**: `to_shared_lake_record()` now emits
`correlation_basis: "declared_alias"` on every row, unconditionally --
a deliberate divergence from ciem-engine's optional keyword, reasoned
through explicitly in `findings.py`'s docstring: unlike ciem-engine,
every real row this exporter ever produces is the NHI-registry case,
since `claude-code` is never a member of identity-fixtures' AWS/GCP
population and never will be. No join/correlation logic was added to
`src/` -- this repo stays exporter-only, per the original session-4
architecture decision; the actual join (`resolve_nhi_identity()`)
stays on ciem-engine's side.

**Real, non-mocked proof, not a structural-similarity claim**: added
`identity-fixtures` as a **dev-only** dependency
(`pyproject.toml`'s `[project.optional-dependencies].dev`, matching
ciem-engine's own git dependency spec) and installed it into this
repo's venv as a fresh, non-editable build from the real repo (`pip
install /home/<user>/identity-fixtures` -- a real wheel build, not an
editable/source-checkout shortcut). `tests/test_real_nhi_correlation.py`
loads `identity_fixtures.load_identity_bridge()` for real and proves a
real `ZeroTrustFinding`, produced by this repo's own
`detect_repeated_denials()` from real audit-event-shaped dicts, carries
an `identity` field that is the literal same string as the registry's
`claude-code` entry -- plus a negative control
(`test_an_identity_never_registered_as_an_nhi_does_not_falsely_resolve`)
proving an unregistered identity does not falsely resolve, so the
positive proof is a genuine lookup.

**Docs brought current**: `docs/ARCHITECTURE.md` gained a new section
distinguishing what's now closed (`claude-code`'s NHI path) from what's
still genuinely unresolved and unrelated (the `bridges[]` MIG<->fixture
alias rows for `admin-user`/`guest-eve`/etc. address a different
identity population entirely, untouched by this session); the
"Deferred to a later session" list no longer claims non-negotiable #4
is blocked on identity-population reconciliation -- what's actually
still deferred is live Athena/Glue provisioning for the export path.
`README.md`'s stale "`docs/ARCHITECTURE.md` (once it exists)" line
(never updated since session 1, despite the file being 708+ lines
across 6 sessions) replaced with the real current status.

**Real test results**: 80 passed (77 prior + 3 new
`test_real_nhi_correlation.py` + 1 existing `test_findings.py` test
updated in place for the new `correlation_basis` field, zero
regressions). `python -m pytest -q`.

## Session 8 (2026-11-02) — Documentation brought current ahead of publication; test collection no longer fails without the private fixtures dependency

**Changed**: documentation corrections and one test-collection fix.
Nothing under `src/` changed.

**Docs brought current**: `README.md` now says plainly that
`identity-fixtures` is a private repository that cannot be installed
from a public clone, that 77 of the 80 tests run without it, and that
the 3 in `tests/test_real_nhi_correlation.py` need it. It gained a
"Known limitations" section noting that the `drive_share_file` role
is not policy-enforced (the note lives in `policy/allowlist.json`).
Non-negotiable #5 now says exactly what is proven (`initialize` and
`tools/list` traffic recorded in the audit log under the resolved
identity, and the `tools/call` deny paths proven live through the
`mcp` client SDK) and what is not (a `tools/call` triggered from
Claude Code's own tool-invocation UI). `docs/ARCHITECTURE.md`: the
stale project-number shorthand is gone; the deferred item for a real allow-list
policy file format was removed because session 5 already built
`policy/allowlist.json`; the pointers to `HANDOFF.md` (which is not
part of the repo) now point at `README.md` and the "Deferred to a
later session" section; the "80 passed" line now notes that its 3 new
tests need `identity-fixtures`. `CLAUDE.md`: a commit hash from another
repo was replaced with a description of that commit.

**Test collection**: without `identity-fixtures`,
`tests/test_real_nhi_correlation.py` failed at import and stopped the
whole run. It now calls `pytest.importorskip("identity_fixtures")`
first, so a clean checkout skips that module.

**Real test results**: `python -m pytest -q` without
`identity-fixtures`: 77 passed, 1 skipped (the module above). The 3
tests in it were not re-run this session; the last run with the
package installed gave 80 passed.
