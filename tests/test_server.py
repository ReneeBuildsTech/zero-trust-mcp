"""
test_server.py -- build_server() wiring: a bad ZTMCP_POLICY_PATH
doesn't crash server assembly (fail-closed end-to-end, not just at
load_policy() in isolation), and exactly one AuditLogger instance is
shared between ZeroTrustMiddleware and tools.py's register_tools()
(session 6) -- confirmed explicitly, not assumed from the wiring.
"""

import logging

from zero_trust_mcp import policy
from zero_trust_mcp.audit import AuditLogger
from zero_trust_mcp.server import build_server


def test_build_server_with_missing_policy_file_falls_back_to_deny_all(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.CRITICAL)
    monkeypatch.setenv("ZTMCP_POLICY_PATH", str(tmp_path / "does_not_exist.json"))
    monkeypatch.setenv("ZTMCP_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))

    build_server()  # must not raise

    assert policy.ALLOWED == {}
    assert any("CRITICAL: policy load failed" in r.message for r in caplog.records)


def test_build_server_with_real_committed_policy_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ZTMCP_POLICY_PATH", "policy/allowlist.json")
    monkeypatch.setenv("ZTMCP_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))

    build_server()

    assert policy.ALLOWED == {"claude-code": frozenset({"drive_list_files", "drive_read_file"})}


def test_build_server_shares_one_audit_logger_instance_not_two(tmp_path, monkeypatch):
    # Confirmed explicitly (not assumed from reading server.py's wiring):
    # exactly one AuditLogger gets constructed during build_server(),
    # proving ZeroTrustMiddleware and tools.py's register_tools() share
    # the same singleton rather than each independently constructing
    # their own instance pointed at the same path.
    instances = []
    original_init = AuditLogger.__init__

    def spy_init(self, log_path):
        instances.append(self)
        original_init(self, log_path)

    monkeypatch.setattr(AuditLogger, "__init__", spy_init)
    monkeypatch.setenv("ZTMCP_POLICY_PATH", "policy/allowlist.json")
    monkeypatch.setenv("ZTMCP_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))

    build_server()

    assert len(instances) == 1
