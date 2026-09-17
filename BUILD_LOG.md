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
