"""
tools.py -- real, meaningful Drive/Slack tool schemas (matching the
actual policy examples the project scope names: "can read Drive files
but not share them," "can post to Slack but not read DM history"), not
generic placeholders. Registered on the gateway's MCPServer so a real
`tools/list` call has something real to discover.

## Handlers are honest stubs, not fabricated responses

None of these can be reached this session -- policy.py's ALLOWED map is
empty, so every tools/call attempt is denied by ZeroTrustMiddleware
before any handler here ever runs. The bodies still need to exist (a
tool with no handler isn't real), and each one raises NotImplementedError
naming the real reason: forwarding to the actual Drive/Slack backend
(which needs real OAuth credentials -- see HANDOFF.md) isn't wired yet.
If a future bug in the allow-list ever let a call through before that
forwarding exists, this fails loudly instead of returning a fabricated
"here are your files" response -- the same "no fabricated MCP server
responses" rule every session in this portfolio follows.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

NOT_YET_WIRED = (
    "zero-trust-mcp does not yet forward to the real {backend} API -- "
    "this tool call was allowed by policy but there is no real backend "
    "integration to execute it against yet. See HANDOFF.md."
)


def register_tools(server: MCPServer) -> None:
    @server.tool(description="List files in the agent's real Google Drive matching a query.")
    async def drive_list_files(query: str = "") -> list[dict]:
        raise NotImplementedError(NOT_YET_WIRED.format(backend="Google Drive"))

    @server.tool(description="Read the content of a real Google Drive file by its file ID.")
    async def drive_read_file(file_id: str) -> str:
        raise NotImplementedError(NOT_YET_WIRED.format(backend="Google Drive"))

    @server.tool(description="Share a real Google Drive file with another email address.")
    async def drive_share_file(file_id: str, email: str, role: str = "reader") -> dict:
        raise NotImplementedError(NOT_YET_WIRED.format(backend="Google Drive"))

    @server.tool(description="Post a real message to a Slack channel.")
    async def slack_post_message(channel: str, text: str) -> dict:
        raise NotImplementedError(NOT_YET_WIRED.format(backend="Slack"))

    @server.tool(description="Read real direct-message history with a Slack user.")
    async def slack_read_dm_history(user_id: str, limit: int = 20) -> list[dict]:
        raise NotImplementedError(NOT_YET_WIRED.format(backend="Slack"))
