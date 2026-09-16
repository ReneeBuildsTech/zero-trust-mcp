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
