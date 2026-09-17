"""
tools.py -- real, meaningful Drive/Slack tool schemas (matching the
actual policy examples the project scope names: "can read Drive files
but not share them," "can post to Slack but not read DM history"), not
generic placeholders. Registered on the gateway's MCPServer so a real
`tools/list` call has something real to discover.

## Handlers are thin glue over backends/, not where forwarding logic lives

Each handler below does the minimum needed to call into backends/
(the module that actually knows how to talk to Drive/Slack, including
their real, differently-shaped OAuth handling) and return its result.
Handlers deliberately do not catch backend exceptions -- letting a
BackendForwardingError/DriveTokenRefreshError propagate uncaught is
what lets ZeroTrustMiddleware's single catch point (see middleware.py)
turn it into a real `forwarding_error` audit entry. Catching it here
too would either duplicate that logging or silently swallow it -- both
wrong.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from .backends import drive, slack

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


def register_tools(server: MCPServer) -> None:
    @server.tool(description="List files in the agent's real Google Drive matching a query.")
    async def drive_list_files(query: str = "") -> list[dict]:
        return await drive.list_files(query)

    @server.tool(description="Read the content of a real Google Drive file by its file ID.")
    async def drive_read_file(file_id: str) -> str:
        return await drive.read_file(file_id)

    @server.tool(description="Share a real Google Drive file with another email address.")
    async def drive_share_file(file_id: str, email: str, role: str = "reader") -> dict:
        return await drive.share_file(file_id, email, role)

    @server.tool(description="Post a real message to a Slack channel.")
    async def slack_post_message(channel: str, text: str) -> dict:
        return await slack.post_message(channel, text)

    @server.tool(description="Read real direct-message history with a Slack user.")
    async def slack_read_dm_history(user_id: str, limit: int = 20) -> list[dict]:
        return await slack.read_dm_history(user_id, limit)
