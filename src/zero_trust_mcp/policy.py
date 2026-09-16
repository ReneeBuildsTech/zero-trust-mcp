"""
policy.py -- non-negotiable #1: deny-by-default, explicit allow-listing
per agent identity, not a blocklist.

`ALLOWED = {}` is not a placeholder -- it is this session's real,
correct state. No policy language/allow-list format has been designed
yet; writing real, meaningful rules ("can read Drive files but not
share them") is deliberately out of scope for this session (see
HANDOFF.md's proposed first-slice scope). An empty allow-list correctly
means every identity is denied every tool, which is exactly the
deny-by-default behavior non-negotiable #1 requires -- there is no
"nothing configured yet, so allow everything" fallback anywhere in this
module.
"""

from __future__ import annotations

ALLOWED: dict[str, frozenset[str]] = {}
"""identity -> the set of tool names that identity may invoke. An
identity with no entry (or an identity of None, i.e. no resolved
bearer token) is denied everything -- see is_allowed()."""


def is_allowed(identity: str | None, tool_name: str) -> bool:
    if identity is None:
        return False
    return tool_name in ALLOWED.get(identity, frozenset())
