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

## Policy: deny-by-default, real v1 state is an empty allow-list

`policy.ALLOWED = {}` is not a placeholder for this session -- it *is*
the real, correct v1 state. No policy language/allow-list file format
has been designed yet (that's future work, once real forwarding to
Drive/Slack exists and there's something real to write meaningful rules
against -- "can read Drive files but not share them" needs the read/
share distinction to actually be wired to real backends first). An
empty allow-list means every identity is denied every tool right now,
which is exactly non-negotiable #1's required behavior -- there is no
"nothing configured, so allow" fallback path anywhere in this codebase.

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

## Deferred to a later session

A real allow-list policy file format (still a plain Python dict);
correlation with `ciem-engine`/MIG findings (non-negotiable #4); systemd
deployment. Real forwarding itself (session 2) is built and unit-tested
against fakes; the real Drive live proof specifically is deferred to
session 3, pending the real interactive GCP project/OAuth-client
registration and consent flow (`scripts/drive_oauth_setup.py`) that
only Renee can complete.
