"""
identity.py -- resolves a real agent identity from an incoming bearer
token, the connection-time identity-binding half of the context-
management design (see docs/ARCHITECTURE.md).

## Why this isn't the SDK's TokenVerifier/AuthSettings

The `mcp` SDK ships a real OAuth-aware auth subsystem
(`mcp.server.auth.provider.TokenVerifier` + `AuthSettings`) -- but
`MCPServer.__init__` requires `issuer_url`/`resource_server_url` the
moment a `token_verifier` is supplied (confirmed by reading
`mcp/server/mcpserver/server.py` directly: "Cannot specify
auth_server_provider or token_verifier without auth settings"). That
machinery is built for a real external OAuth 2.0 authorization
server/protected-resource-metadata flow -- standing one up just to bind
one static, pre-shared bearer token to one real identity string would
be a disproportionate amount of new infrastructure for this session's
actual need. This module does the simpler, still-real thing instead:
read the raw `Authorization` header directly (`ctx.request` is a real
Starlette `Request` for the streamable-HTTP transport this gateway
uses -- confirmed by reading `mcp/server/streamable_http.py`) and check
it against a real, environment-provided token map. Revisit if this
gateway ever needs to sit behind an actual external identity provider.

## Real tokens, not committed

AGENT_TOKENS is populated from ZTMCP_AGENT_TOKENS, a JSON object mapping
bearer token -> agent identity name, e.g.
'{"<real-generated-secret>": "claude-code"}'. Never hardcoded, never
committed -- see .env.example.
"""

from __future__ import annotations

import json
import os


def _load_agent_tokens() -> dict[str, str]:
    raw = os.environ.get("ZTMCP_AGENT_TOKENS", "")
    if not raw:
        return {}
    return json.loads(raw)


AGENT_TOKENS: dict[str, str] = _load_agent_tokens()


def resolve_identity(authorization_header: str | None) -> str | None:
    """Returns the real agent identity bound to this bearer token, or
    None if the header is missing, malformed, or the token isn't
    recognized. None must always be treated as "no identity" by
    callers -- deny-by-default, never a default identity."""
    if not authorization_header:
        return None
    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return AGENT_TOKENS.get(token)
