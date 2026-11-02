"""
test_real_nhi_correlation.py -- non-negotiable #4, the real proof: a
repeated_denied_tool_access finding, exported through this repo's own
to_shared_lake_record(), genuinely resolves against identity-fixtures'
real nhi_registry entry for claude-code -- loaded from the actual
installed identity-fixtures package (identity_fixtures.load_identity_bridge(),
the package's own real, importlib.resources-backed loader), not an
inline dict standing in for it. Same standard as ciem-engine's own
non-mocked correlation proofs (see ciem-engine's
tests/test_real_bridge_correlation.py).

This repo does not import load_identity_bridge() in src/ -- it stays
exporter-only, per the original non-negotiable #4 architecture (see
docs/ARCHITECTURE.md and findings.py's module docstring). This test
lives in tests/ only, as a dev-dependency-gated proof that this repo's
real output is genuinely consumable by the join that happens on
ciem-engine's side (resolve_nhi_identity()), not a claim that this
repo performs that join itself.
"""

from datetime import datetime, timezone

import pytest

pytest.importorskip("identity_fixtures")

from identity_fixtures import load_identity_bridge  # noqa: E402

from zero_trust_mcp.findings import ZeroTrustFinding, detect_repeated_denials, to_shared_lake_record

NOW = datetime(2026, 9, 17, 12, 0, 0, tzinfo=timezone.utc)


def _denied_event(identity, tool_name, request_id):
    return {
        "timestamp": "2026-09-17T00:00:00+00:00",
        "identity": identity,
        "method": "tools/call",
        "tool_name": tool_name,
        "decision": "denied",
        "reason": "not in allow-list",
        "request_id": request_id,
    }


def test_real_nhi_registry_has_the_expected_claude_code_entry():
    # Loaded for real from the actual installed identity-fixtures
    # package -- not an inline dict standing in for it.
    bridge = load_identity_bridge()
    entries = bridge["nhi_registry"]["entries"]
    assert len(entries) == 1

    claude_code = entries[0]
    assert claude_code["identity_name"] == "claude-code"
    assert claude_code["principal_type"] == "ai_agent"
    assert claude_code["source_system"] == "zero-trust-mcp"
    assert claude_code["source_of_truth_ref"].endswith("policy/allowlist.json")


def test_a_real_repeated_denied_tool_access_finding_resolves_against_the_real_nhi_registry():
    """The actual end-to-end proof: a real ZeroTrustFinding, produced
    by this repo's own real detector from real audit-event-shaped
    dicts, carries an identity field that is the *literal same string*
    as identity-fixtures' real nhi_registry entry's identity_name --
    genuinely joinable, not just structurally similar."""
    events = [_denied_event("claude-code", "slack_post_message", str(i)) for i in range(5)]
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_type == "repeated_denied_tool_access"

    record = to_shared_lake_record(finding, run_timestamp="2026-09-17T12:00:00+00:00")
    assert record["correlation_basis"] == "declared_alias"

    bridge = load_identity_bridge()
    nhi_by_name = {e["identity_name"]: e for e in bridge["nhi_registry"]["entries"]}

    resolved = nhi_by_name.get(record["identity"])
    assert resolved is not None, (
        f"exported identity {record['identity']!r} did not resolve against any "
        "real identity-fixtures nhi_registry entry"
    )
    assert resolved["source_system"] == "zero-trust-mcp"
    assert resolved["principal_type"] == "ai_agent"


def test_an_identity_never_registered_as_an_nhi_does_not_falsely_resolve():
    """Guards against a trivial pass: an identity this repo has never
    actually resolved from a real bearer token must NOT resolve
    against the real registry -- proves the check above is a genuine
    lookup, not a tautology."""
    finding = ZeroTrustFinding(
        identity_id="some-other-agent",
        finding_type="repeated_denied_tool_access",
        tool_name="drive_list_files",
        denial_count=5,
        confidence=None,
        rationale="r",
    )
    record = to_shared_lake_record(finding, run_timestamp="2026-09-17T12:00:00+00:00")

    bridge = load_identity_bridge()
    nhi_by_name = {e["identity_name"]: e for e in bridge["nhi_registry"]["entries"]}
    assert record["identity"] not in nhi_by_name
