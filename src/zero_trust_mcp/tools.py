"""
tools.py -- real, meaningful Drive/Slack tool schemas (matching the
actual policy examples the project scope names: "can read Drive files
but not share them," "can post to Slack but not read DM history"), not
generic placeholders. Registered on the gateway's MCPServer so a real
`tools/list` call has something real to discover.

## Why handlers log forwarding failures themselves (session 6)

Through session 5, this module's own docstring said the opposite of
what's below: "letting a BackendForwardingError/DriveTokenRefreshError
propagate uncaught is what lets ZeroTrustMiddleware's single catch
point turn it into a real forwarding_error audit entry." That was
wrong -- proven wrong live, not just reconsidered. Reading the real
`mcp` SDK source showed `MCPServer._handle_call_tool()` catches every
exception a tool handler raises and converts it into a normal
`CallToolResult(is_error=True)` *before* `ZeroTrustMiddleware`'s own
`try/except` around `call_next()` ever runs -- middleware's catch
block was unreachable dead code, and a real backend failure was being
audited as `"allowed"`. See `forwarding.py`'s module docstring and
`docs/ARCHITECTURE.md`'s non-negotiable #3 section for the full
investigation.

This is a **deliberate reversal** of session 2's "middleware is the
sole audit-writing point" principle, forced by what the real SDK
actually does, not a stylistic change -- a future reader should not
"fix" this back to the old pattern without reading that section first.
Every handler below routes its real backend call through
`forwarding.run_forwarding_call()`, the one place that still has the
original exception intact and can log it accurately.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context

from .audit import AuditLogger
from .backends import drive, slack
from .forwarding import run_forwarding_call
from .identity import resolve_identity

REGISTERED_TOOL_NAMES: frozenset[str] = frozenset({
    "drive_list_files",
    "drive_read_file",
    "drive_share_file",
    "slack_post_message",
    "slack_read_dm_history",
})
"""The real, currently-registered tool names -- used by policy.py's
load_policy() to reject a policy file that grants a tool name that
doesn't exist (a real typo-catching check, not just shape validation).
Keep this in sync with the @server.tool-decorated functions below; a
plain constant is simplest for 5 tools that don't change often, and
mismatches would be caught immediately by test_policy.py's real
load_policy() tests against these actual names."""


def _identity_for(ctx: Context) -> str | None:
    headers = ctx.headers
    return resolve_identity(headers.get("authorization") if headers else None)


def register_tools(server: MCPServer, audit_logger: AuditLogger) -> None:
    """`audit_logger` must be the exact same AuditLogger instance passed
    to ZeroTrustMiddleware (see server.py's build_server()) -- one
    shared singleton, one audit.jsonl, written from two call sites
    (middleware for allowed/denied, this module for forwarding
    failures) rather than two independent loggers racing on the same
    file. AuditLogger.record() is already thread-locked and reopens
    the file by path on every write, so two call sites sharing one
    instance is safe by the same construction that already made
    logrotate-without-copytruncate safe (session 3)."""

    @server.tool(description="List files in the agent's real Google Drive matching a query.")
    async def drive_list_files(ctx: Context, query: str = "") -> list[dict]:
        return await run_forwarding_call(
            audit_logger,
            identity=_identity_for(ctx),
            tool_name="drive_list_files",
            request_id=ctx.request_id,
            call=drive.list_files(query),
        )

    @server.tool(description="Read the content of a real Google Drive file by its file ID.")
    async def drive_read_file(ctx: Context, file_id: str) -> str:
        return await run_forwarding_call(
            audit_logger,
            identity=_identity_for(ctx),
            tool_name="drive_read_file",
            request_id=ctx.request_id,
            call=drive.read_file(file_id),
        )

    @server.tool(description="Share a real Google Drive file with another email address.")
    async def drive_share_file(ctx: Context, file_id: str, email: str, role: str = "reader") -> dict:
        return await run_forwarding_call(
            audit_logger,
            identity=_identity_for(ctx),
            tool_name="drive_share_file",
            request_id=ctx.request_id,
            call=drive.share_file(file_id, email, role),
        )

    @server.tool(description="Post a real message to a Slack channel.")
    async def slack_post_message(ctx: Context, channel: str, text: str) -> dict:
        return await run_forwarding_call(
            audit_logger,
            identity=_identity_for(ctx),
            tool_name="slack_post_message",
            request_id=ctx.request_id,
            call=slack.post_message(channel, text),
        )

    @server.tool(description="Read real direct-message history with a Slack user.")
    async def slack_read_dm_history(ctx: Context, user_id: str, limit: int = 20) -> list[dict]:
        return await run_forwarding_call(
            audit_logger,
            identity=_identity_for(ctx),
            tool_name="slack_read_dm_history",
            request_id=ctx.request_id,
            call=slack.read_dm_history(user_id, limit),
        )
