"""
forwarding.py -- session 6's fix for a real accuracy bug (non-negotiable
#3): a policy-allowed call whose real backend call then failed was being
audited as `decision="allowed", reason="...forwarded successfully"`,
because `ZeroTrustMiddleware`'s own `try/except` around `call_next()`
never actually saw the exception -- see docs/ARCHITECTURE.md's
"Non-negotiable #3: the forwarding_error reachability bug (session 6)"
section for the full investigation and why the fix has to live here,
not in middleware.py.

## The one-line version of why this moved out of middleware.py

Read the real installed `mcp` SDK source (not assumed): `MCPServer.
_handle_call_tool()` (`mcp/server/mcpserver/server.py`) is the actual
registered handler for `tools/call`, and it has its own unconditional
`except Exception: return CallToolResult(..., is_error=True)` around
the tool invocation -- it never re-raises. `_handle_call_tool` sits
*below* `ZeroTrustMiddleware` in the call chain (`call_next(ctx)`
resolves to it), so by the time `call_next()` returns to middleware,
any exception a tool handler raised has already been caught and
converted into a normal, non-exceptional return value. Nothing
wrapping `call_next()` from outside can ever see the original
exception -- it has to be caught here, inside the handler, before it
reaches the SDK's own tool-dispatch machinery.

## One shared function, not five independent try/except blocks

`run_forwarding_call()` is the single place every real tool handler in
`tools.py` routes through. A future 6th tool (a new Drive/Slack tool,
or a third backend) gets this behavior automatically by calling this
function, rather than being able to silently reintroduce this exact
bug by hand-writing its own try/except and getting it wrong.

Every real failure -- a known `BackendForwardingError`/
`DriveTokenRefreshError`, or anything else entirely unanticipated --
is caught, audited with `decision="forwarding_error"`, and turned into
the same generic, non-leaky `CallToolResult`. There is deliberately no
bare `except (BackendForwardingError, DriveTokenRefreshError)` that
lets a third, unknown exception type fall through uncaught: an
unanticipated exception is exactly the kind of thing that must never
fall through to the old broken "silently allowed" behavior just
because it doesn't match a known type. It's logged as
`"unexpected_error: ..."`, distinguishable in the audit trail from a
known backend failure, so an operator can tell "the backend is down"
apart from "there's a real bug here" without reading a stack trace
first.
"""

from __future__ import annotations

from typing import Any, Awaitable

from mcp_types import CallToolResult, TextContent

from .audit import AuditLogger
from .backends import BackendForwardingError, DriveTokenRefreshError

GENERIC_FORWARDING_ERROR_MESSAGE = (
    "zero-trust-mcp: this request was allowed by policy, but the upstream "
    "backend call failed. Ask an operator to check the audit log for details."
)


async def run_forwarding_call(
    audit_logger: AuditLogger,
    *,
    identity: str | None,
    tool_name: str,
    request_id: str | None,
    call: Awaitable[Any],
) -> Any:
    """Awaits `call` (the real backend call, e.g. `drive.list_files(query)`
    -- a coroutine object, not yet run when passed in). On success,
    returns the real result unchanged and logs nothing itself --
    `ZeroTrustMiddleware` logs the `"allowed"` row once `call_next()`
    returns with `is_error` false, exactly as it always has. On any
    failure, logs exactly one `forwarding_error` row here (this is the
    only place with the real exception type/detail still intact) and
    returns a `CallToolResult(is_error=True)` directly -- which passes
    through the SDK's own result conversion unchanged (confirmed by
    reading `FuncMetadata.convert_result()`: `isinstance(result,
    CallToolResult)` returns it as-is) -- so `ZeroTrustMiddleware` sees
    `is_error=True` and correctly skips its own `"allowed"` log instead
    of double-logging this request."""
    try:
        return await call
    except DriveTokenRefreshError as exc:
        reason = (
            f"drive_token_refresh_failed: {exc} -- integration-wide, "
            "not just this one call; likely needs Drive re-consent "
            "(scripts/drive_oauth_setup.py), not a transient retry"
        )
    except BackendForwardingError as exc:
        reason = f"forwarding_failed: {exc!r}"
    except Exception as exc:
        # Not one of the two known backend-failure types -- a genuine,
        # unanticipated bug. Still caught, still audited, still turned
        # into a safe generic result: never allowed to fall through to
        # the old broken "silently allowed" behavior for anything the
        # two typed excepts above don't cover.
        reason = f"unexpected_error (not a known backend failure type): {exc!r}"

    audit_logger.record(
        identity=identity,
        method="tools/call",
        tool_name=tool_name,
        decision="forwarding_error",
        reason=reason,
        request_id=request_id,
    )
    return CallToolResult(
        content=[TextContent(type="text", text=GENERIC_FORWARDING_ERROR_MESSAGE)],
        is_error=True,
    )
