"""
server.py -- assembles the real gateway: one MCPServer, the
ZeroTrustMiddleware enforcement/audit point, and the real Drive/Slack
tool schemas. Runs over Streamable HTTP -- the deployment requirement
("must stay up and listening", persistent systemd service, not a timer)
is a network-facing, always-on service, which only the HTTP transport
provides; stdio servers are spawned per-connection by the client and
don't listen for anything (see HANDOFF.md's context-management design
section for the full reasoning).
"""

from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer

from . import policy
from .audit import AuditLogger
from .middleware import ZeroTrustMiddleware
from .tools import REGISTERED_TOOL_NAMES, register_tools


def build_server() -> MCPServer:
    audit_log_path = os.environ.get("ZTMCP_AUDIT_LOG_PATH", "logs/audit.jsonl")
    audit_logger = AuditLogger(audit_log_path)

    policy_path = os.environ.get("ZTMCP_POLICY_PATH", "policy/allowlist.json")
    policy.ALLOWED = policy.load_policy(policy_path, REGISTERED_TOOL_NAMES)

    server = MCPServer(
        name="zero-trust-mcp",
        version="0.1.0",
        instructions=(
            "Zero-trust gateway in front of Google Drive and Slack. "
            "Every tool call is policy-checked against a per-agent-identity "
            "allow-list before it runs; denied calls return an error, not a "
            "fabricated result."
        ),
        middleware=[ZeroTrustMiddleware(audit_logger)],
    )
    # Same audit_logger instance passed to both -- one shared singleton,
    # not two AuditLoggers independently pointed at the same path. See
    # tools.py's register_tools() docstring and docs/ARCHITECTURE.md's
    # non-negotiable #3 section for why tools.py needs it too now.
    register_tools(server, audit_logger)
    return server


def main() -> None:
    server = build_server()
    host = os.environ.get("ZTMCP_HOST", "127.0.0.1")
    port = int(os.environ.get("ZTMCP_PORT", "8787"))
    server.run(transport="streamable-http", host=host, port=port)


if __name__ == "__main__":
    main()
