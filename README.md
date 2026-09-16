# zero-trust-mcp

> **Portfolio context:** Platform sibling to [ciem-engine](https://github.com/ReneeBuildsTech/ciem-engine) and [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance).

A zero-trust access-control proxy for MCP (Model Context Protocol) servers. Sits in front of real MCP servers — Google Drive and Slack in v1 — and enforces deny-by-default, per-agent-identity access policy on every tool call, with a full audit trail.

Not a reference server with built-in access control: a real gateway that works with MCP servers it didn't write.

## Status

Early build. See `docs/ARCHITECTURE.md` (once it exists) for the real design and `BUILD_LOG.md` for session-by-session build history.

## Non-negotiables

1. Deny-by-default — explicit allow-listing per agent identity
2. Real-time enforcement at invocation time
3. Full audit trail — every tool-call attempt, approved and denied
4. Compounds with `ciem-engine`/`multicloud-identity-governance` findings
5. Proven against a real agent (Claude Code itself)

## License

MIT
