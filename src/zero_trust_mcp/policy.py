"""
policy.py -- non-negotiable #1: deny-by-default, explicit allow-listing
per agent identity, not a blocklist.

## Loading a real policy file (session 5)

`ALLOWED` used to be a hardcoded, permanently-empty module-level dict.
It's now populated once at startup by `load_policy()`, reading a real
JSON file at `ZTMCP_POLICY_PATH` (see `.env.example`). Several real,
deliberate design decisions here, not implementation details:

- **Fail-closed on any load problem, whole-file, not per-entry.** A
  missing file, invalid JSON, a malformed entry, or a single unknown
  tool name (one not in `tools.py`'s real `REGISTERED_TOOL_NAMES`)
  rejects the ENTIRE file and falls back to `ALLOWED = {}` -- never a
  per-entry skip that keeps the good entries and silently drops the
  bad one. Considered per-entry tolerance explicitly and rejected it:
  a partially-loaded policy is itself hard to reason about from the
  running state -- a silently-dropped entry looks identical, from the
  outside, to an intentional deny-by-default "no entry" state, which
  could mask a real configuration bug indefinitely (nobody would
  notice an identity quietly not getting a grant they were supposed to
  have). A whole-file rejection is loud and unambiguous instead -- the
  same "fail closed, not open" lesson this project has followed since
  `pam-sim`'s `failurePolicy: Ignore -> Fail` correction (session 1),
  applied to policy *loading* now, not just policy *enforcement*. The
  cost -- one typo denies everything until someone notices and fixes
  it -- is small and acceptable for a personal-use, few-identity
  gateway; the benefit is that "the policy file is broken" is always
  loud, never silently degraded.
- **The fallback is loud, not blended into routine startup chatter.**
  Every failure logs via `logging.critical()` with a fixed
  `"CRITICAL: policy load failed"` prefix and names the specific
  problem (missing file, JSON parse error, or the exact bad
  identity/tool name) -- greppable and unmistakable as a real incident,
  not something that blends into INFO-level startup noise.
- **Not audited via `AuditLogger`/`audit.jsonl`.** A policy load is a
  startup/lifecycle event, not a per-request tool-call-attempt -- that
  file's actual contract, per non-negotiable #3's own wording. Logged
  to stdout/stderr instead, captured by journald under systemd, the
  same already-established channel for this class of event (matches
  how uvicorn's own startup lines already land there -- see session
  3's live proof).
- **Restart-required, not hot-reload.** A policy change needs
  `systemctl restart zero-trust-mcp.service`. Hot-reload would
  reintroduce session 3's "does deny-by-default hold across a state
  transition" question without a clean process boundary (a trigger
  mechanism, a request straddling a reload, a reload failure
  corrupting in-memory state mid-update) -- real complexity with no
  stated need driving it. Deferred, not built.
- **A reserved `"_"`-prefixed top-level key is documentation, never an
  identity** -- e.g. `policy/allowlist.json`'s `"_notes"` key, used to
  flag gaps like `drive_share_file`'s unenforced `role` parameter
  directly next to the schema, since real JSON has no comment syntax.

See `docs/ARCHITECTURE.md` for the full non-negotiable #1 policy-
loading investigation, the whole-file-vs-per-entry tradeoff writeup,
and live-proof results (including why session 3's original restart
proof doesn't automatically extend to this loader).
"""

from __future__ import annotations

import json
import logging

ALLOWED: dict[str, frozenset[str]] = {}
"""identity -> the set of tool names that identity may invoke. An
identity with no entry (or an identity of None, i.e. no resolved
bearer token) is denied everything -- see is_allowed(). Populated by
load_policy() at startup; empty is the correct, safe state both for
"no policy file configured yet" and for "policy file failed to load" --
there is no "nothing configured, so allow everything" fallback
anywhere in this module."""


def is_allowed(identity: str | None, tool_name: str) -> bool:
    if identity is None:
        return False
    return tool_name in ALLOWED.get(identity, frozenset())


def load_policy(path: str, known_tool_names: frozenset[str]) -> dict[str, frozenset[str]]:
    """Loads and validates a real policy file, or returns {} (deny
    everything) on any problem -- never raises, never partially
    applies a bad file. See module docstring for the whole-file-reject
    rationale and the CRITICAL logging behavior. `known_tool_names`
    should be `tools.REGISTERED_TOOL_NAMES` in real use; passed as a
    parameter (not imported directly) to keep this module's only
    dependency explicit and easy to test against a fake tool set."""
    try:
        with open(path) as f:
            raw = json.load(f)
    except FileNotFoundError:
        logging.critical(f"CRITICAL: policy load failed -- no file at {path!r}; falling back to deny-all")
        return {}
    except json.JSONDecodeError as exc:
        logging.critical(
            f"CRITICAL: policy load failed -- {path!r} is not valid JSON ({exc}); falling back to deny-all"
        )
        return {}

    if not isinstance(raw, dict):
        logging.critical(
            f"CRITICAL: policy load failed -- {path!r}'s top level must be a JSON object, "
            f"got {type(raw).__name__}; falling back to deny-all"
        )
        return {}

    result: dict[str, frozenset[str]] = {}
    for key, value in raw.items():
        if key.startswith("_"):
            continue  # reserved for human-readable documentation (e.g. "_notes") -- never an identity

        if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
            logging.critical(
                f"CRITICAL: policy load failed -- identity {key!r} in {path!r} must map to a list "
                "of tool-name strings; falling back to deny-all"
            )
            return {}

        unknown = sorted(t for t in value if t not in known_tool_names)
        if unknown:
            logging.critical(
                f"CRITICAL: policy load failed -- identity {key!r} in {path!r} grants unknown "
                f"tool(s) {unknown!r} (not among this gateway's real registered tools "
                f"{sorted(known_tool_names)!r}); falling back to deny-all"
            )
            return {}

        result[key] = frozenset(value)

    return result
