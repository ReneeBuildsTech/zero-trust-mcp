# Architecture

zero-trust-mcp is a real MCP server (not a reference implementation with
built-in access control bolted in) that sits in front of real upstream
MCP servers -- Google Drive and Slack in v1 -- and enforces per-agent-
identity, deny-by-default policy on every tool call, with a full audit
trail. See `README.md` for the project scope and status; this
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
  deliberately deferred past this session (see "Deferred to a later session"
  below).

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
- **Enforcement + audit originally designed as centralized in
  `middleware.py`** -- this was wrong, proven wrong live in session 5
  and fixed in session 6. See "Non-negotiable #3: the forwarding_error
  reachability bug (session 6)" below for the real mechanism as it
  actually works today: `decision="forwarding_error"` (still kept
  **distinct from `"denied"`** in `AuditEvent`, still with the same
  `drive_token_refresh_failed` distinguishing prefix) is now logged
  from `tools.py`/`forwarding.py`, not `middleware.py`.
- **No raw exception detail reaches the caller** -- true today, but
  deliberately, not incidentally as it was between sessions 2 and 6
  (see below): the audit log gets the full detail (`repr()` of the
  real exception, backend error text); the MCP response handed back to
  the calling agent is always the same generic, non-leaky message
  (`GENERIC_FORWARDING_ERROR_MESSAGE` in `forwarding.py`) regardless of
  what actually failed.
- **`identity.py` unchanged, no overlap**: it remains the *incoming*
  half (agent -> gateway); `backends/` is the *outgoing* half (gateway
  -> Drive/Slack). No shared state, no duplicated auth logic between
  the two -- confirmed deliberately before writing any of this, per
  the explicit flag raised at the start of this session.

## Non-negotiable #3: the forwarding_error reachability bug (session 6)

A live proof in session 5 surfaced a real bug, not part of that
session's own scope: the audit log for a real, policy-allowed
`drive_list_files` call read `decision: "allowed", reason: "...
forwarded successfully"` even though the actual result was a genuine
backend failure. This section is why, and what changed.

**Root cause, confirmed by reading the real installed `mcp` SDK source,
not assumed**: `ToolManager.call_tool()` has no try/except at all.
`Tool.run()` (`mcp/server/mcpserver/tools/base.py`) does catch a
handler's exception, but re-raises it as `ToolError`/`UnexpectedToolError`
-- still a raised exception, not swallowed yet. The actual swallowing
happens one level up, in `MCPServer._handle_call_tool()`
(`mcp/server/mcpserver/server.py`) -- the real registered handler for
`tools/call`, which `call_next()` resolves to. It has its own
unconditional `except Exception: return CallToolResult(...,
is_error=True)` and never re-raises. Because `_handle_call_tool` sits
*below* `ZeroTrustMiddleware` in the call chain, by the time
`call_next(ctx)` returns control to middleware, the exception has
already been caught and converted into a normal, non-exceptional
return value. Nothing wrapping `call_next()` from outside can ever see
the original exception -- middleware's old `try/except` around
`call_next()` was unreachable dead code from the moment it was
written, confirmed live only because a real Drive credential was
missing and the resulting failure got audited as a success.

**Blast radius, checked piece by piece against the real SDK rather
than assumed from the one symptom**:
- The backend-level catch (`backends/slack.py`/`drive.py` converting a
  timeout into `BackendForwardingError`) was always correct and
  unaffected -- only the layer above it (recording the failure) was
  broken.
- The generic caller-facing message was already true before this fix,
  but by accident: `UnexpectedToolError`'s own hardcoded `"Error
  executing tool <name>"` message was what the caller actually saw,
  not `middleware.py`'s own (dead) code path. Now it's deliberate --
  see below.
- `DriveTokenRefreshError`'s distinguishable signature was a real, live
  gap: by the time `_handle_call_tool` converts the exception, the
  specific type is already gone, so the corresponding `except
  DriveTokenRefreshError` clause in the old `middleware.py` was equally
  unreachable.
- The deny path is unaffected, confirmed by reading the code structure
  rather than assumed from the bug's own report: the deny branch
  returns its own `CallToolResult` directly and never calls
  `call_next()` at all -- the real tool handler body never runs for a
  denied call, so `_handle_call_tool` never enters the picture. Sessions
  1 and 3's deny-path live proofs remain fully valid.
- `findings.py`'s `detect_repeated_denials()` is unaffected: it filters
  on `decision == "denied"`. A misrecorded `"allowed"` row fails that
  check exactly the same way a correctly-recorded `"forwarding_error"`
  row would have -- excluded either way, no miscounting.

**The fix, and why it had to reverse a session 2 principle**: the only
place with enough information to log this accurately is *inside*
`tools.py`'s handlers, before the exception ever reaches `Tool.run()`'s
own wrapping. Confirmed the SDK supports exactly what's needed: a
handler can accept an injected `ctx: Context` parameter (confirmed live
via `t.context_kwarg` on the registered `Tool` objects), and
`Context.headers`/`Context.request_id` expose the identical data
`middleware.py` already uses to resolve identity -- so a handler can
independently reconstruct everything needed for a correct audit entry.
Also confirmed live: a handler returning a `CallToolResult` object
directly passes through the SDK's `FuncMetadata.convert_result()`
unchanged (`isinstance(result, CallToolResult): return result`), so a
handler can deliberately hand back a controlled, generic error result
instead of raising.

`src/zero_trust_mcp/forwarding.py` (new) -- `run_forwarding_call()` is
the **one shared function** every real tool handler in `tools.py`
routes through, not five independent try/except blocks (a future 6th
tool, or a third backend, gets this behavior automatically rather than
being able to silently reintroduce this exact bug by hand-writing its
own catch and getting it wrong). It catches `DriveTokenRefreshError`
and `BackendForwardingError` with their existing distinguishing
reasons, **and** a bare `except Exception` for anything else entirely
unanticipated -- logged as `"unexpected_error: ..."`, still audited,
still turned into a safe generic result, never allowed to fall through
to the old broken "silently allowed" behavior just because it doesn't
match a known type. `tools.py`'s `register_tools()` now takes the same
`AuditLogger` instance `server.py` passes to `ZeroTrustMiddleware` --
confirmed to be the literal same singleton, not two `AuditLogger`s
independently pointed at the same path (a dedicated test constructs
`build_server()` with `AuditLogger.__init__` spied and asserts it's
called exactly once). `middleware.py`'s `"allowed"` branch is now
simpler and correct: it calls `call_next()`, and logs `"allowed"` only
if the returned result's `is_error` is false -- if it's true, the
handler has already logged the real `forwarding_error` row itself, and
logging `"allowed"` on top would double-log the request.

**This is a deliberate reversal of session 2's "middleware is the sole
audit-writing point" principle, not a stylistic drift** -- forced by
what the real SDK actually does, which makes it structurally
impossible for middleware to observe a tool handler's specific failure
anymore. A future session reading session 2's original principle
should read this section before "fixing" `tools.py`'s handler-level
logging back to the old, broken, middleware-only pattern.

**A real seam, tested directly, not just its two ends separately**:
the boundary between `tools.py`/`forwarding.py` logging failures and
`middleware.py` logging allowed/skipping based on `result.is_error` is
exactly the kind of place a future bug could double-log or silently
drop a request. `tests/test_forwarding_integration.py` wires a real
`ZeroTrustMiddleware` and a real `run_forwarding_call()` together
against one shared, real `AuditLogger` and asserts **exactly one** row
for every real outcome -- success, `BackendForwardingError`,
`DriveTokenRefreshError`, an entirely unanticipated exception, and
denial -- not just that the right row exists with the right content.

For the record, precisely: this test was **correctly designed** -- it
checked the right property (exactly one row per request, not just the
right content) against a real `ZeroTrustMiddleware` and a real
`run_forwarding_call()`, not a fully mocked pair of ends tested in
isolation. It still passed against the pre-fix, buggy `middleware.py`,
because the double it was fed for `call_next()`'s return value (a bare
`CallToolResult` object) wasn't what the real SDK actually produces at
that seam (a serialized wire dict). So it verified the right property,
correctly, of a system that wasn't the real one -- a distinct failure
mode from "the test was wrong," worth keeping distinct: the assertion
and the wiring were sound; the input fed into that wiring was an
unverified assumption about a third party's behavior.

**A second, humbling instance of the exact same class of bug, caught
by the live proof this fix's own unit tests were supposed to
guarantee against**: the first implementation of `middleware.py`'s
`if not getattr(result, "is_error", False)` check passed all 77 unit/
integration tests -- including the new `test_forwarding_integration.py`
seam tests written specifically to catch a double-logging bug -- and
still double-logged every single allowed call against the real
systemd-managed process (`forwarding_error` correctly, immediately
followed by a spurious `allowed` for the same request). Root cause:
`ServerRunner._inner` (`mcp/server/runner.py`) serializes the handler's
`CallToolResult` into a plain wire dict (`model_dump(by_alias=True,
...)`, wire key `isError`) *inside* the middleware chain, before
`call_next()` ever returns to `ZeroTrustMiddleware` -- so `result` is
ordinarily a dict with an `isError` key, never a `CallToolResult`
object with an `is_error` attribute. `getattr()` on a dict never finds
`is_error` (a dict has no such attribute regardless of its own keys),
so it silently returned `False` every time. The unit tests didn't
catch it because their hand-written fake `call_next` functions
returned real `CallToolResult` objects directly -- exactly the same
category of mistake session 2's original tests made, reproduced one
level deeper while fixing it. Fixed with `_result_is_error()`
(`middleware.py`), which checks the dict/`isError` shape first and
falls back to the object/`is_error` attribute defensively. Re-verified
live afterward -- see the proof list below, which reflects the fix
after this correction, not before it.

**The general lesson, not just this specific fix** (worth restating on
its own, since the specific fix -- check the wire-format dict's
`isError` key, not a `CallToolResult.is_error` attribute -- is
necessary but narrow, and won't help recognize a *different* mismatch
next time): **a test double's return shape is not evidence about what
the real dependency actually returns.** A fake `call_next` that
compiles, type-checks, and returns something plausible-looking is
still just an assumption about the SDK's behavior until it's checked
against a live run of the real thing. This project's own tests looked
identical either way -- correct assertions, real `AuditLogger`, a real
`ZeroTrustMiddleware` -- while quietly resting on a hand-built stand-in
for the one boundary that mattered. The only thing that actually
verifies a mock's shape matches reality is exercising the real running
process, which is why this whole project has insisted on a live proof
every session rather than trusting a green test suite alone; this
session is the second time that discipline is the only reason a real
bug got caught rather than shipped.

**Proven live, through the real systemd-managed process, not just
unit tests**:
1. Real generic `BackendForwardingError` (Drive, `ZTMCP_DRIVE_TOKEN_CACHE_PATH`
   unset entirely): exactly 3 new audit rows for one call
   (`initialize`, `notifications/initialized`, one `forwarding_error`)
   -- no spurious `allowed` row. Caller received the exact, deliberate
   `GENERIC_FORWARDING_ERROR_MESSAGE` text, byte for byte.
2. Real `DriveTokenRefreshError` (`ZTMCP_DRIVE_TOKEN_CACHE_PATH` set but
   pointing at a missing file): exactly one `forwarding_error` row,
   `drive_token_refresh_failed` prefix intact, no double-log.
3. Real generic `BackendForwardingError` via a *different* backend
   (Slack, `ZTMCP_SLACK_BOT_TOKEN` unset, `slack_post_message`
   temporarily granted for this proof): exactly one `forwarding_error`
   row -- confirms the fix isn't Drive-specific.
4. The genuinely-unanticipated-exception fallback (`except Exception`
   in `run_forwarding_call()`, addition #3) -- initially covered only
   by unit/integration tests, not live, until caught as a real gap
   before commit: a `ValueError` was temporarily injected at the top
   of `backends/drive.py::list_files()` (a real, disposable fault, the
   same "corrupt it, prove the safety net, revert it" pattern already
   used for session 5's policy-file proof), the real running service
   restarted, and a real client call confirmed exactly one
   `forwarding_error` row with reason `"unexpected_error (not a known
   backend failure type): ValueError(...)"`, the same generic
   caller-facing message, and no double-log. The fault was then
   reverted (`git diff` on the file confirmed zero diff afterward) and
   the full suite re-run clean before proceeding.
5. Deny path re-confirmed unaffected: `drive_share_file` (never
   granted) still produces exactly one `denied` row; `call_next()`
   (and therefore the whole tool-invocation stack) never runs.
6. "Real success still logs allowed" is proven by
   `test_forwarding_integration.py`'s real (non-SDK) integration test,
   not by a live call: every real backend (Drive and Slack) still
   fails without configured credentials, the same gap open since
   session 2 -- genuinely live-proving a real success remains blocked
   on the Slack/Drive live-proof credentials, not something to fake
   here. Non-`tools/call` methods (`initialize`, `tools/list`, etc.)
   logging `"allowed"` regardless of backend state has been live-proven
   every session since session 1 and is unaffected by any of this.
7. Real policy file restored, real `systemctl restart`, clean load (no
   `CRITICAL`), clean `systemctl stop`/`disable` teardown -- confirmed
   `inactive`/`disabled` afterward, matching every prior session's
   discipline.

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
simple`, `User=`/`Group=<user>`, the venv's absolute `python3`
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
Since PID1/root does the reading (not the `User=<user>` child, which
never touches this file itself -- it just inherits the already-parsed
environment), `root:root 600` is correct and tighter than the
originally-planned `<user>:<user> 600`.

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
shared Python import; `iam-auditor-ai` got its own sibling table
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
| `correlation_basis` | always `"declared_alias"`, on every row -- this producer's only real join path into the shared lake is identity-fixtures' `nhi_registry`, so there is no other case to be conditional about (ciem-engine's own `to_shared_lake_record()` takes it as an optional keyword and omits the key when not given) |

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

## Non-negotiable #4 update: the identity-population reconciliation gap is closed for claude-code (later session)

Session 4 above left real end-to-end correlation blocked on the same
identity-population gap ciem-engine's own MIG-correlation session hit:
`claude-code` (zero-trust-mcp's only real identity) shares zero organic
overlap with MIG's real `identity_map.json` identities or
identity-fixtures' real AWS/GCP roster. That gap is now closed for this
identity, but not by giving `claude-code` a fake membership in either
population -- identity-fixtures shipped a real, committed
`identity_bridge.json` (`identity_fixtures.load_identity_bridge()`)
whose `nhi_registry` section is a structurally separate mechanism from
the `bridges[]` MIG<->fixture alias list: a registry of real, external,
non-fixture identities. Its one real entry is `claude-code` itself
(`principal_type: "ai_agent"`, `source_system: "zero-trust-mcp"`,
`source_of_truth_ref` pointing at this repo's own real
`policy/allowlist.json`) -- a direct registration of the real identity
this repo already produces, not an alias standing in for a match that
doesn't exist.

**What changed on this repo's side**: `findings.py`'s
`to_shared_lake_record()` now emits `correlation_basis: "declared_alias"`
on every row, unconditionally -- not as an optional keyword the way
ciem-engine's own `to_shared_lake_record()` takes it. ciem-engine's
`Finding` population spans multiple real identity kinds (a direct
identity-fixtures match, a bridge-translated MIG identity, or an
NHI-registry resolution), so its own `correlation_basis` is conditional
on which kind produced the row. `ZeroTrustFinding.identity_id` has
exactly one real kind, always: the bearer-token-resolved agent identity
from `identity.py`'s `resolve_identity()`, which is never a member of
identity-fixtures' AWS/GCP population and never will be -- every real
row this exporter ever produces is, by construction, the declared-alias/
NHI-registry case. `tests/test_real_nhi_correlation.py` proves this
against the real installed `identity-fixtures` package (a fresh,
non-editable build from the real repo, not an editable/source-checkout
shortcut, not an inline stand-in dict): a real `ZeroTrustFinding`
produced by this repo's own `detect_repeated_denials()` carries an
`identity` field that is the literal same string as
`nhi_registry.entries[0].identity_name`, and a negative-control test
(`test_an_identity_never_registered_as_an_nhi_does_not_falsely_resolve`)
confirms an unregistered identity does *not* resolve, so the positive
proof is a genuine lookup, not a tautology.

**What this repo still does not do, and won't**: the actual join
(`resolve_nhi_identity()`, reading this same real registry) lives on
ciem-engine's side, proven there directly against the real installed
package (`ciem-engine/tests/test_real_bridge_correlation.py`). This
repo stays exporter-only, per the original session-4 architecture
decision -- no `load_identity_bridge()` import, no join/correlation
logic added to `src/`. `identity-fixtures` is a **dev-only** test
dependency here (`pyproject.toml`'s `[project.optional-dependencies].dev`),
proving this repo's real output is genuinely consumable by that join,
not a claim that this repo performs it.

**Still genuinely unresolved, and distinct from the above**: the
`bridges[]` MIG<->fixture alias rows (`admin-user`/`guest-eve`/etc.)
address a *different* identity population than `claude-code`'s NHI
entry -- those remain declared aliases for MIG's human/service-account
identities, not organic matches, and that part of the gap is
unaffected by this update. It was never zero-trust-mcp's gap to close;
`claude-code` never needed a `bridges[]`-style alias in the first
place, since it was never part of either population to begin with.

`python -m pytest -q` -> **80 passed** (77 prior + 3 new; the 3 new tests need the private `identity-fixtures` package and are skipped without it).

## Deferred to a later session

Real
forwarding itself (session 2) is built and unit-tested against fakes;
the real Drive/Slack live proofs specifically are still deferred,
pending the real interactive Slack app creation and GCP project/
OAuth-client registration + consent flow (`scripts/drive_oauth_setup.py`)
that only Renee can complete. The identity-population reconciliation
decision that previously blocked non-negotiable #4 is resolved for
`claude-code` specifically (see the update above, this repo's own real
NHI-registry proof) -- what's still deferred is provisioning the actual
live `okta_siem_db.zero_trust_mcp_findings` Glue table and S3 write
path so a real detection run's rows genuinely land in the shared lake,
not just shape correctly for it.
