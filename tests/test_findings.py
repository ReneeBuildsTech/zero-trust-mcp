"""
test_findings.py -- non-negotiable #4. Real audit-event-shaped dicts
(matching AuditLogger.record()'s actual JSON-Lines shape) fed through
detect_repeated_denials(), plus to_shared_lake_record()'s shape.
"""

from datetime import datetime, timedelta, timezone

from zero_trust_mcp.findings import (
    DEFAULT_THRESHOLD,
    DEFAULT_WINDOW_DAYS,
    ZeroTrustFinding,
    detect_repeated_denials,
    to_shared_lake_record,
)

NOW = datetime(2026, 9, 17, 12, 0, 0, tzinfo=timezone.utc)


def _event(identity, tool_name, decision, days_ago=0, reason="r", method="tools/call"):
    ts = NOW - timedelta(days=days_ago)
    return {
        "timestamp": ts.isoformat(),
        "identity": identity,
        "method": method,
        "tool_name": tool_name,
        "decision": decision,
        "reason": reason,
        "request_id": "1",
    }


def test_below_threshold_produces_no_finding():
    events = [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD - 1)]
    findings = detect_repeated_denials(events, now=NOW)
    assert findings == []


def test_at_threshold_produces_one_finding_with_correct_count():
    events = [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    assert findings[0].identity_id == "claude-code"
    assert findings[0].tool_name == "drive_list_files"
    assert findings[0].denial_count == DEFAULT_THRESHOLD
    assert findings[0].finding_type == "repeated_denied_tool_access"


def test_above_threshold_counts_all_matching_denials():
    events = [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD + 5)]
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    assert findings[0].denial_count == DEFAULT_THRESHOLD + 5


def test_forwarding_error_events_never_count_toward_the_threshold():
    events = [_event("claude-code", "drive_list_files", "forwarding_error") for _ in range(10)]
    findings = detect_repeated_denials(events, now=NOW)
    assert findings == []


def test_allowed_events_never_count_toward_the_threshold():
    events = [_event("claude-code", "drive_list_files", "allowed") for _ in range(10)]
    findings = detect_repeated_denials(events, now=NOW)
    assert findings == []


def test_mixed_decisions_only_denied_counted():
    events = (
        [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD)]
        + [_event("claude-code", "drive_list_files", "forwarding_error") for _ in range(10)]
        + [_event("claude-code", "drive_list_files", "allowed") for _ in range(10)]
    )
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    assert findings[0].denial_count == DEFAULT_THRESHOLD


def test_distinct_identity_tool_pairs_are_independent():
    events = (
        [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD)]
        + [_event("claude-code", "slack_post_message", "denied") for _ in range(1)]
        + [_event("other-agent", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD)]
    )
    findings = detect_repeated_denials(events, now=NOW)
    pairs = {(f.identity_id, f.tool_name) for f in findings}
    assert pairs == {("claude-code", "drive_list_files"), ("other-agent", "drive_list_files")}


def test_denial_exactly_at_window_boundary_is_included():
    events = [_event("claude-code", "drive_list_files", "denied", days_ago=DEFAULT_WINDOW_DAYS) for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    assert findings[0].denial_count == DEFAULT_THRESHOLD


def test_denial_just_inside_window_is_included():
    just_inside = DEFAULT_WINDOW_DAYS - 0.01
    events = [_event("claude-code", "drive_list_files", "denied", days_ago=just_inside) for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(events, now=NOW)
    assert len(findings) == 1
    assert findings[0].denial_count == DEFAULT_THRESHOLD


def test_denial_just_outside_window_is_excluded():
    just_outside = DEFAULT_WINDOW_DAYS + 0.01
    events = [_event("claude-code", "drive_list_files", "denied", days_ago=just_outside) for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(events, now=NOW)
    assert findings == []


def test_old_and_recent_denials_split_correctly_around_the_window():
    old = [_event("claude-code", "drive_list_files", "denied", days_ago=DEFAULT_WINDOW_DAYS + 1) for _ in range(10)]
    recent = [_event("claude-code", "drive_list_files", "denied", days_ago=1) for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(old + recent, now=NOW)
    assert len(findings) == 1
    assert findings[0].denial_count == DEFAULT_THRESHOLD


def test_custom_threshold_and_window_are_honored():
    events = [_event("claude-code", "drive_list_files", "denied", days_ago=20) for _ in range(2)]
    assert detect_repeated_denials(events, threshold=2, window_days=30, now=NOW)[0].denial_count == 2
    assert detect_repeated_denials(events, threshold=2, window_days=7, now=NOW) == []
    assert detect_repeated_denials(events, threshold=3, window_days=30, now=NOW) == []


def test_confidence_is_always_none_never_fabricated():
    events = [_event("claude-code", "drive_list_files", "denied") for _ in range(DEFAULT_THRESHOLD)]
    findings = detect_repeated_denials(events, now=NOW)
    assert findings[0].confidence is None


def test_verified_safe_defaults_false():
    finding = ZeroTrustFinding(
        identity_id="claude-code",
        finding_type="repeated_denied_tool_access",
        tool_name="drive_list_files",
        denial_count=5,
        confidence=None,
        rationale="r",
    )
    assert finding.verified_safe is False


def test_to_shared_lake_record_shape():
    finding = ZeroTrustFinding(
        identity_id="claude-code",
        finding_type="repeated_denied_tool_access",
        tool_name="drive_list_files",
        denial_count=5,
        confidence=None,
        rationale="repeated denials",
    )
    record = to_shared_lake_record(finding, run_timestamp="2026-09-17T12:00:00+00:00")

    assert set(record.keys()) == {
        "run_timestamp",
        "finding_id",
        "finding_type",
        "identity",
        "detail",
        "remediated",
        "correlation_basis",
    }
    assert record["run_timestamp"] == "2026-09-17T12:00:00+00:00"
    assert record["finding_id"] == "claude-code:repeated_denied_tool_access:drive_list_files"
    assert record["finding_type"] == "repeated_denied_tool_access"
    assert record["identity"] == "claude-code"
    assert record["remediated"] == 0
    assert record["correlation_basis"] == "declared_alias"
    assert record["detail"] == {
        "tool_name": "drive_list_files",
        "denial_count": 5,
        "confidence": None,
        "rationale": "repeated denials",
        "verified_safe": False,
    }
