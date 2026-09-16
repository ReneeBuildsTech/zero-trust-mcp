import json
import os

import pytest

from zero_trust_mcp.audit import AuditLogger


@pytest.fixture
def audit_logger(tmp_path):
    return AuditLogger(str(tmp_path / "audit.jsonl"))


def test_record_writes_one_real_json_line(audit_logger):
    audit_logger.record(
        identity="claude-code",
        method="tools/call",
        tool_name="drive_list_files",
        decision="denied",
        reason="no allow-list entry",
        request_id="1",
    )
    with open(audit_logger.log_path) as f:
        lines = f.readlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["identity"] == "claude-code"
    assert row["method"] == "tools/call"
    assert row["tool_name"] == "drive_list_files"
    assert row["decision"] == "denied"
    assert row["reason"] == "no allow-list entry"
    assert row["request_id"] == "1"
    assert "timestamp" in row


def test_multiple_records_append_in_order(audit_logger):
    audit_logger.record(identity="a", method="tools/list", tool_name=None, decision="allowed", reason="r1")
    audit_logger.record(identity="a", method="tools/call", tool_name="x", decision="denied", reason="r2")
    with open(audit_logger.log_path) as f:
        rows = [json.loads(line) for line in f]
    assert [r["reason"] for r in rows] == ["r1", "r2"]


def test_invalid_decision_raises(audit_logger):
    with pytest.raises(ValueError):
        audit_logger.record(identity="a", method="tools/call", tool_name="x", decision="maybe", reason="r")


def test_creates_parent_directory_if_missing(tmp_path):
    nested_path = tmp_path / "nested" / "dir" / "audit.jsonl"
    logger = AuditLogger(str(nested_path))
    logger.record(identity=None, method="tools/list", tool_name=None, decision="allowed", reason="r")
    assert os.path.exists(nested_path)
