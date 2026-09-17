"""
middleware.py -- where non-negotiables #1 (deny-by-default), #2
(real-time enforcement), and #3 (full audit trail) actually meet the
wire. One `ServerMiddleware` wraps every inbound MCP request/
notification (confirmed by reading `mcp/server/context.py`'s own
`ServerMiddleware` docstring: it "runs at the top of `ServerRunner.
_on_request`/`_on_notify`... before any validation, lookup, or
handshake"), so this is the single real enforcement point -- not
something duplicated per registered tool.

Enforcement is scoped to `tools/call` specifically -- the actual
invocation, matching non-negotiable #2's own wording ("blocks calls at
invocation time"). `tools/list` (discovery) is allowed through
unconditionally: describing the API surface isn't the same action as
executing part of it, and an agent needs to be able to see what exists
in order for a human to ever grant it anything. Every request this
middleware sees is still logged, regardless of method, for a complete
trail (not just tools/call).

## Forwarding failures are audited too, and are never a silent allow

A policy-allowed call still runs a real backend call (tools.py's
handlers now call into backends/). This module is the single place
that awaits call_next() and is therefore also the single place that
can observe a real backend failure (network error, timeout, expired
Drive credential). Such a failure is caught here and logged with
decision="forwarding_error" -- a value distinct from "denied" (see
audit.py's AuditEvent docstring for why they must not be conflated)
-- and the caller gets a generic, non-leaky error message back. The
full failure detail (backend error text, exception repr) goes only to
the audit log, never into the MCP response returned to the calling
agent -- the audit trail is allowed to be as detailed as it needs to
be; a response an untrusted-by-default caller can read is not the
place for that detail.
"""

from __future__ import annotations

from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerMiddleware, ServerRequestContext
from mcp_types import CallToolResult, TextContent

from .audit import AuditLogger
from .backends import DriveTokenRefreshError
from .identity import resolve_identity
from .policy import is_allowed

_GENERIC_FORWARDING_ERROR_MESSAGE = (
    "zero-trust-mcp: this request was allowed by policy, but the upstream "
    "backend call failed. Ask an operator to check the audit log for details."
)


class ZeroTrustMiddleware(ServerMiddleware[Any]):
    def __init__(self, audit_logger: AuditLogger):
        self.audit_logger = audit_logger

    def _identity_for(self, ctx: ServerRequestContext[Any, Any]) -> str | None:
        if ctx.request is None:
            return None
        return resolve_identity(ctx.request.headers.get("authorization"))

    async def __call__(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        identity = self._identity_for(ctx)
        request_id = str(ctx.request_id) if ctx.request_id is not None else None

        if ctx.method != "tools/call":
            self.audit_logger.record(
                identity=identity,
                method=ctx.method,
                tool_name=None,
                decision="allowed",
                reason="non-tools/call method, not policy-enforced (see module docstring)",
                request_id=request_id,
            )
            return await call_next(ctx)

        tool_name = ctx.params.get("name") if ctx.params else None
        tool_name = tool_name if isinstance(tool_name, str) else None

        if is_allowed(identity, tool_name or ""):
            try:
                result = await call_next(ctx)
            except DriveTokenRefreshError as exc:
                self.audit_logger.record(
                    identity=identity,
                    method=ctx.method,
                    tool_name=tool_name,
                    decision="forwarding_error",
                    reason=(
                        f"drive_token_refresh_failed: {exc} -- integration-wide, "
                        "not just this one call; likely needs Drive re-consent "
                        "(scripts/drive_oauth_setup.py), not a transient retry"
                    ),
                    request_id=request_id,
                )
                return CallToolResult(
                    content=[TextContent(type="text", text=_GENERIC_FORWARDING_ERROR_MESSAGE)],
                    is_error=True,
                )
            except Exception as exc:
                self.audit_logger.record(
                    identity=identity,
                    method=ctx.method,
                    tool_name=tool_name,
                    decision="forwarding_error",
                    reason=f"forwarding_failed: {exc!r}",
                    request_id=request_id,
                )
                return CallToolResult(
                    content=[TextContent(type="text", text=_GENERIC_FORWARDING_ERROR_MESSAGE)],
                    is_error=True,
                )

            self.audit_logger.record(
                identity=identity,
                method=ctx.method,
                tool_name=tool_name,
                decision="allowed",
                reason="explicit allow-list entry matched, forwarded successfully",
                request_id=request_id,
            )
            return result

        reason = (
            "no bearer token / unrecognized token, no identity resolved"
            if identity is None
            else f"identity {identity!r} has no allow-list entry for tool {tool_name!r}"
        )
        self.audit_logger.record(
            identity=identity,
            method=ctx.method,
            tool_name=tool_name,
            decision="denied",
            reason=reason,
            request_id=request_id,
        )
        return CallToolResult(
            content=[TextContent(type="text", text=f"Access denied by zero-trust-mcp: {reason}")],
            is_error=True,
        )
