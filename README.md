# zero-trust-mcp

> **Portfolio context:** Platform sibling to [ciem-engine](https://github.com/ReneeBuildsTech/ciem-engine) and [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance).

A zero-trust access-control proxy for MCP (Model Context Protocol) servers. Sits in front of real MCP servers — Google Drive and Slack in v1 — and enforces deny-by-default, per-agent-identity access policy on every tool call, with a full audit trail.

Not a reference server with built-in access control: a real gateway that works with MCP servers it didn't write.

## Status

v1 built and tested (80 passing tests, `python -m pytest -q`). See `docs/ARCHITECTURE.md` for the full technical design and investigation trail, and `BUILD_LOG.md` for session-by-session build history.

Real Google Drive/Slack OAuth live-proofs and live Athena/Glue provisioning for the shared-lake export are still deferred (see `docs/ARCHITECTURE.md`'s "Deferred to a later session"). The systemd deployment is built and has been live-proven multiple times, but is stopped between sessions rather than left running continuously.

## Non-negotiables

1. Deny-by-default — explicit allow-listing per agent identity, fail-closed policy loading
2. Real-time enforcement at invocation time
3. Full audit trail — every tool-call attempt, approved and denied
4. Compounds with `ciem-engine`/`multicloud-identity-governance` findings — exporter-only by design; real, non-mocked proof that this repo's real output resolves against identity-fixtures' real `nhi_registry` for its one real agent identity, `claude-code`
5. Proven against a real agent (Claude Code itself)

## License

MIT
