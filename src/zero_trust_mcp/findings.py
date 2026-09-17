"""
findings.py -- non-negotiable #4: zero-trust-mcp's own real finding
type, exported in a shape compatible with ciem-engine's own
Finding/to_shared_lake_record() row contract. See docs/ARCHITECTURE.md
for the full non-negotiable #4 investigation, including the real
identity-overlap gap this is honestly blocked on for end-to-end
correlation against real MIG/ciem-engine data (the same gap
ciem-engine's own MIG correlation session hit and documented, not a
new one).

## Why "repeated denied tool access," not raw audit rows

A single `denied` audit event is deny-by-default working correctly,
not evidence of anything wrong -- mapping every denial 1:1 onto a
finding would misrepresent normal operation as a security finding.
The real signal worth surfacing is a *pattern*: an identity repeatedly
denied the same tool. `forwarding_error` events are deliberately
excluded from this detector -- that's an operational/backend-health
signal (a stale credential, a timeout), not an over-privilege signal,
and out of scope for this non-negotiable.

## No shared Python import with ciem-engine, by design

This portfolio's real interop mechanism between these repos is a
shared JSONL row shape feeding sibling Glue tables -- confirmed by
reading ciem-engine's own `correlation/mig_correlation.py` docstring
and MIG's `scripts/s3_ingest.py` directly -- never a shared Python
import; these are standalone repos with their own venvs, not
libraries of each other (`iam-auditor-ai` got its own sibling Glue
table for exactly this reason, despite needing the same kind of
cross-project correlation). `ZeroTrustFinding` is therefore a small,
local dataclass, not an import of `ciem_engine.findings.Finding` --
but `to_shared_lake_record()` below produces the identical top-level
row shape ciem-engine's does (`run_timestamp, finding_id,
finding_type, identity, detail, remediated`), which is the actual
interop contract. The `detail` sub-object's internal fields are
producer-specific by the same established precedent (MIG's `detail`
shape already differs from ciem-engine's).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

DEFAULT_THRESHOLD = 3
"""A denial count at or above this, within the lookback window, is
worth surfacing as a finding. Documented, deliberately simple -- not
empirically tuned, since there's no real correlated data yet to tune
it against. Same spirit as ciem-engine's COMBINED_CONFIDENCE_BOOST."""

DEFAULT_WINDOW_DAYS = 7
"""Fixed lookback window, not a rolling/sliding scan: counts denials
within the last window_days as of run-time, undecayed -- a denial
outside the window doesn't count at all, it isn't down-weighted.

7, not 30: this finding exists to surface recent probing/reaching-
beyond-scope behavior for security monitoring, where a week is long
enough to avoid flagging a single noisy session but short enough to
stay actionable. A 30-day window would smooth out exactly the kind of
short burst this finding exists to catch, and would keep flagging
long-stale activity long after it stopped being new information.

A rate-based threshold (N denials within *any* rolling span, not just
"as of now") would be the more expressive long-term version of this --
deliberately not built this session, since it needs a sliding-window
scan rather than a simple cutoff filter. This fixed-window version is
the right-sized fix for what's actually needed today."""


@dataclass
class ZeroTrustFinding:
    identity_id: str
    """The bearer-token-resolved agent identity string from
    identity.py's resolve_identity() -- e.g. "claude-code". This is the
    literal join key any future correlation work depends on; see
    docs/ARCHITECTURE.md for what real identity population it does and
    doesn't overlap with today."""
    finding_type: str
    """Plain string, not a shared enum import -- see module docstring
    on why this doesn't import ciem_engine.findings.FindingType.
    "repeated_denied_tool_access" is the only value this module emits
    today."""
    tool_name: str
    denial_count: int
    confidence: float | None
    """Always None -- a denial count is a real, computed number, not a
    probabilistic confidence score, so there is nothing honest to put
    here. Never fabricated to satisfy this field's type -- the same
    trap ciem-engine's SHADOWED_GRANT finding type already documented
    and its CorrelatedFinding.combined_confidence bug already hit."""
    rationale: str
    verified_safe: bool = False
    """Always False -- zero-trust-mcp has no simulation/remediation
    mechanism (unlike ciem-engine's simulate.py). Kept as a real field
    with one constant default so a future Athena UNION-style query
    across sibling tables doesn't need a schema-shape special case for
    it -- same reasoning ciem-engine used for its own `remediated`
    column, which stays 0 for the same kind of reason."""


def detect_repeated_denials(
    audit_events: list[dict],
    *,
    threshold: int = DEFAULT_THRESHOLD,
    window_days: int = DEFAULT_WINDOW_DAYS,
    now: datetime | None = None,
) -> list[ZeroTrustFinding]:
    """Groups real audit events (AuditEvent-shaped dicts -- identity,
    method, tool_name, decision, reason, timestamp) by (identity,
    tool_name), counts "denied" events (never "forwarding_error" --
    see module docstring) whose timestamp falls within the last
    window_days as of `now` (defaults to real UTC now), and emits one
    ZeroTrustFinding for each pair whose count meets or exceeds
    threshold. The window's lower bound is inclusive: an event exactly
    window_days old still counts; anything older is excluded entirely,
    not down-weighted (see DEFAULT_WINDOW_DAYS's docstring)."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=window_days)

    counts: dict[tuple[str, str], int] = defaultdict(int)
    for event in audit_events:
        if event.get("decision") != "denied":
            continue
        identity = event.get("identity")
        tool_name = event.get("tool_name")
        if identity is None or tool_name is None:
            continue
        timestamp = datetime.fromisoformat(event["timestamp"])
        if timestamp < cutoff:
            continue
        counts[(identity, tool_name)] += 1

    findings = []
    for (identity, tool_name), count in counts.items():
        if count < threshold:
            continue
        findings.append(
            ZeroTrustFinding(
                identity_id=identity,
                finding_type="repeated_denied_tool_access",
                tool_name=tool_name,
                denial_count=count,
                confidence=None,
                rationale=(
                    f"identity {identity!r} was denied access to tool "
                    f"{tool_name!r} {count} times in the last {window_days} "
                    "day(s) -- repeated attempts beyond its allow-list, not "
                    "a single blocked call."
                ),
            )
        )
    return findings


def to_shared_lake_record(finding: ZeroTrustFinding, run_timestamp: str) -> dict:
    """Shapes one ZeroTrustFinding into the row dict a future
    okta_siem_db.zero_trust_mcp_findings Glue table would read --
    identical top-level shape to ciem-engine's own
    to_shared_lake_record() (run_timestamp, finding_id, finding_type,
    identity, detail, remediated, correlation_basis), the actual
    interop contract; see module docstring. The detail sub-object's
    fields are producer-specific by established precedent. Pure
    shaping only -- no S3 write, no live table exists yet (see
    docs/ARCHITECTURE.md).

    ## correlation_basis is unconditional here, unlike ciem-engine's

    ciem-engine's own to_shared_lake_record() takes correlation_basis
    as an optional keyword, since ciem-engine's Finding population
    spans multiple real identity kinds: a direct identity-fixtures
    identity_id (no bridge involved, correlation_basis omitted), a
    bridge-translated MIG identity ("declared_alias"), or the separate
    NHI-resolution path. finding.identity_id here has exactly one real
    kind, always: the bearer-token-resolved agent identity from
    identity.py's resolve_identity() (see ZeroTrustFinding's own
    docstring) -- e.g. "claude-code". That identity is never a member
    of identity-fixtures' AWS/GCP population and never will be; its
    only real join path into the shared lake is identity-fixtures'
    nhi_registry (confirmed directly: nhi_registry's one real entry,
    "claude-code", has identity_name == the exact literal value
    finding.identity_id already holds, source_system ==
    "zero-trust-mcp", source_of_truth_ref pointing at this repo's own
    policy/allowlist.json -- see tests/test_real_nhi_correlation.py).
    So every real row this function ever produces is, by construction,
    a declared-alias/NHI-registry row -- there is no other case to be
    conditional about, unlike ciem-engine's multi-population Finding
    stream. "declared_alias" is therefore emitted on every row, not
    passed as an optional keyword."""
    finding_id = f"{finding.identity_id}:{finding.finding_type}:{finding.tool_name}"
    return {
        "run_timestamp": run_timestamp,
        "finding_id": finding_id,
        "finding_type": finding.finding_type,
        "identity": finding.identity_id,
        "detail": {
            "tool_name": finding.tool_name,
            "denial_count": finding.denial_count,
            "confidence": finding.confidence,
            "rationale": finding.rationale,
            "verified_safe": finding.verified_safe,
        },
        "remediated": 0,
        # Always 0 -- zero-trust-mcp has no remediation action, matching
        # ciem-engine's own reasoning for keeping this column constant
        # rather than omitting it.
        "correlation_basis": "declared_alias",
    }
