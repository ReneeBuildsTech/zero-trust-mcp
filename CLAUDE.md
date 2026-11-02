# zero-trust-mcp

A zero-trust access-control proxy for MCP (Model Context Protocol) servers.
Sits in front of real MCP servers — Google Drive and Slack in v1 — and
enforces deny-by-default, per-agent-identity access policy on every tool
call, with a full audit trail. Not a reference server with built-in access
control: a real gateway that works with MCP servers it didn't write. See
`README.md` for the current status and `docs/ARCHITECTURE.md` for the real
technical design and investigation trail.

## Operating norms

- **Every session that changes code must update `BUILD_LOG.md`,
  `docs/ARCHITECTURE.md`, and `README.md` together before being
  considered closed — not `BUILD_LOG.md` alone.** This is corrective,
  responding to a real recurrence in this exact repo, not a generic
  best-practice reminder: this repo's own `README.md` read
  "`docs/ARCHITECTURE.md` (once it exists)" for 6 consecutive sessions
  despite that file being a real, 708-line doc since session 1 — never
  caught until a dedicated status-review session flagged it on
  2026-09-17. Separately, `multicloud-identity-governance`'s ADR-008 was
  referenced by name across that codebase (`shared_lake_export.tf`,
  `s3_ingest.py`, `config.py`, `BUILD_LOG.md`) starting 2026-08-22 but
  was never actually written until a commit in `multicloud-identity-governance` reconstructed it
  retroactively three days later, from git history and Terraform rather
  than from memory of the decision at the time it was made. A code
  change with an out-of-sync `README.md` or `docs/ARCHITECTURE.md` is
  not a closed session.
