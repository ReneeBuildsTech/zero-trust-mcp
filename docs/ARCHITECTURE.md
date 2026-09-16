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

## Tools registered (real schemas, honest stubs)

`drive_list_files`, `drive_read_file`, `drive_share_file`,
`slack_post_message`, `slack_read_dm_history` -- matching the project
scope's own real policy examples (read vs. share on Drive, post vs. DM
history read on Slack), not generic placeholders. Every handler raises
`NotImplementedError` naming the real reason (no Drive/Slack backend
forwarding is wired yet) rather than returning a fabricated result --
consistent with "no fabricated MCP server responses" holding even for a
hypothetical future bug that let a call through before real forwarding
exists.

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

Real forwarding to Drive/Slack's actual backends for an *approved* call
(needs the gateway's own OAuth credentials -- reuse `Sentinel`'s
existing Slack bot, register a fresh app, or OAuth directly against the
same real MCP endpoints Claude Code already uses); a real allow-list
policy file format; correlation with `ciem-engine`/MIG findings
(non-negotiable #4); systemd deployment.
