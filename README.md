# zero-trust-mcp

> **Portfolio context:** Platform sibling to [ciem-engine](https://github.com/ReneeBuildsTech/ciem-engine) and [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance).

A zero-trust access-control proxy for MCP (Model Context Protocol) servers. Sits in front of real MCP servers — Google Drive and Slack in v1 — and enforces deny-by-default, per-agent-identity access policy on every tool call, with a full audit trail.

Not a reference server with built-in access control: a real gateway that works with MCP servers it didn't write.

## Status

v1 built and tested (80 tests, `python -m pytest -q`): 77 run without `identity-fixtures`, and the 3 in `tests/test_real_nhi_correlation.py` run only when it is installed. `identity-fixtures` is a private repository and is not installable from a public clone; without it that module is skipped. See `docs/ARCHITECTURE.md` for the full technical design and investigation trail, and `BUILD_LOG.md` for session-by-session build history.

Real Google Drive/Slack OAuth live-proofs and live Athena/Glue provisioning for the shared-lake export are still deferred (see `docs/ARCHITECTURE.md`'s "Deferred to a later session"). The systemd deployment is built and has been live-proven multiple times, but is stopped between sessions rather than left running continuously.

## Non-negotiables

1. Deny-by-default — explicit allow-listing per agent identity, fail-closed policy loading
2. Real-time enforcement at invocation time
3. Full audit trail — every tool-call attempt, approved and denied
4. Compounds with `ciem-engine`/`multicloud-identity-governance` findings — exporter-only by design; real, non-mocked proof that this repo's real output resolves against identity-fixtures' real `nhi_registry` for its one real agent identity, `claude-code`
5. Exercised against a real agent (Claude Code itself): its `initialize` and `tools/list` traffic reached a live gateway and was recorded in the audit log under the resolved identity, and the `tools/call` deny paths were proven live through the `mcp` client SDK. A `tools/call` triggered from Claude Code's own tool-invocation UI is not yet proven (see `docs/ARCHITECTURE.md`, "What's proven live, not assumed")

## Known limitations

- The `role` parameter of `drive_share_file` (reader/writer/owner) is not enforced by policy: granting the tool allows sharing at any role, not just reader (see the note in `policy/allowlist.json`).

## Private dependency

`identity-fixtures` is a shared synthetic dataset repository that is private for now: it has not yet been through its pre-release audit and is planned for a separate release. The `dev` extra in `pyproject.toml` pins it by commit, so installing that extra and running the 3 tests in `tests/test_real_nhi_correlation.py` need read access to it. Without it those tests are skipped and the other 77 run as usual.

## Test

```
python -m pytest -q
```

Last full run (2026-11-12): 80 passed, with `identity-fixtures` installed.

## License

MIT
