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

## Forwarding failures: audited in tools.py now, not here (session 6)

Through session 5, this module caught a forwarding failure itself,
inside a `try/except` around `call_next()`. That was based on a wrong
assumption about the real `mcp` SDK, proven wrong live: `MCPServer.
_handle_call_tool()` (the actual registered `tools/call` handler,
which `call_next()` resolves to) catches every exception a tool
handler raises and returns a normal `CallToolResult(is_error=True)` --
it never re-raises. This module's old `try/except` around `call_next()`
was therefore unreachable dead code; a real backend failure was being
logged as `"allowed"`. See `forwarding.py`'s module docstring and
`docs/ARCHITECTURE.md`'s non-negotiable #3 section for the full
investigation and why the fix has to live in `tools.py`, where the
original exception is still intact, not here.

This module's own responsibility is now narrower but still correct:
call `call_next()`, and log `"allowed"` only if the result it returns
is *not* an error -- if it is, `tools.py`'s handler (via
`forwarding.run_forwarding_call()`) has already logged the real
`forwarding_error` row itself, and logging `"allowed"` here too would
double-log the same request. `decision="forwarding_error"` stays a
value distinct from `"denied"` (see `audit.py`'s `AuditEvent`
docstring) -- just written from a different call site than session 2
originally put it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerMiddleware, ServerRequestContext
from mcp_types import CallToolResult, TextContent

from .audit import AuditLogger
from .identity import resolve_identity
from .policy import is_allowed


def _result_is_error(result: Any) -> bool:
    """Whether `call_next()`'s return value represents an error result.

    Confirmed live, not assumed: `ServerRunner._inner`
    (`mcp/server/runner.py`) serializes the handler's `CallToolResult`
    into a plain wire dict (`model_dump(by_alias=True, ...)`, wire key
    `isError`) *inside* the middleware chain, before `call_next()` ever
    returns control to us -- so `result` here is ordinarily a dict with
    an `isError` key, not a `CallToolResult` object with an `is_error`
    attribute. An earlier version of this function used
    `getattr(result, "is_error", False)`, which silently returns
    `False` for any dict (a dict has no such attribute, regardless of
    its own keys) -- a real, reproduced-live double-logging bug: every
    allowed call logged `"allowed"` even when the handler had already
    logged a `forwarding_error`. Caught only by testing against the
    real running systemd process, not unit tests with a hand-written
    fake `call_next` that (wrongly) returned a `CallToolResult` object
    directly. Checks both shapes defensively -- a dict (the real,
    common case) and a bare object (in case some caller ever bypasses
    serialization)."""
    if isinstance(result, Mapping):
        return bool(result.get("isError", False))
    return bool(getattr(result, "is_error", False))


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
            result = await call_next(ctx)
            # A tool handler that hit a real backend failure has already
            # logged its own forwarding_error row (see tools.py/
            # forwarding.py) and returned a CallToolResult(is_error=True)
            # -- not raised -- so logging "allowed" here too would
            # double-log the same request. See _result_is_error()'s own
            # docstring for why this can't be a plain attribute check.
            if not _result_is_error(result):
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
