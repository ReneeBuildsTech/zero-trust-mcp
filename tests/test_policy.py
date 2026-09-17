import json
import logging

import pytest

from zero_trust_mcp import policy

REAL_TOOLS = frozenset({"drive_list_files", "drive_read_file", "drive_share_file", "slack_post_message"})


def test_module_level_default_is_empty_and_denies_everything():
    # The module-level default before load_policy() ever runs (e.g. a
    # fresh import in a test process that never calls build_server()).
    # Since session 5 this is a *default*, not a permanent state -- a
    # real deployment populates it via load_policy() at startup (see
    # server.py). Still the correct, safe value to start from: no
    # "nothing configured yet, so allow everything" fallback anywhere.
    assert policy.ALLOWED == {}


def test_no_identity_is_always_denied(monkeypatch):
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})
    assert policy.is_allowed(None, "drive_list_files") is False


def test_identity_with_no_allow_list_entry_is_denied(monkeypatch):
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})
    assert policy.is_allowed("some-other-identity", "drive_list_files") is False


def test_identity_with_matching_allow_list_entry_is_allowed(monkeypatch):
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})
    assert policy.is_allowed("claude-code", "drive_list_files") is True


def test_allowed_tool_does_not_grant_other_tools(monkeypatch):
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})
    assert policy.is_allowed("claude-code", "drive_share_file") is False


def _critical_records(caplog):
    return [r for r in caplog.records if r.levelno == logging.CRITICAL]


def test_load_policy_valid_file(tmp_path):
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({"claude-code": ["drive_list_files", "drive_read_file"]}))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {"claude-code": frozenset({"drive_list_files", "drive_read_file"})}


def test_load_policy_ignores_underscore_prefixed_reserved_keys(tmp_path):
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({
        "_notes": {"drive_share_file": "role not enforced yet"},
        "_schema": "some doc string",
        "claude-code": ["drive_list_files"],
    }))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {"claude-code": frozenset({"drive_list_files"})}


def test_load_policy_missing_file_falls_back_to_empty_and_logs_critical(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    missing = tmp_path / "does_not_exist.json"
    result = policy.load_policy(str(missing), REAL_TOOLS)
    assert result == {}
    records = _critical_records(caplog)
    assert len(records) == 1
    assert "CRITICAL: policy load failed" in records[0].message
    assert str(missing) in records[0].message


def test_load_policy_malformed_json_falls_back_to_empty_and_logs_critical(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    path.write_text("{not valid json")
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {}
    assert "CRITICAL: policy load failed" in _critical_records(caplog)[0].message


def test_load_policy_non_object_top_level_falls_back_to_empty(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps(["not", "an", "object"]))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {}
    assert "CRITICAL: policy load failed" in _critical_records(caplog)[0].message


def test_load_policy_entry_not_a_list_falls_back_to_empty(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({"claude-code": "drive_list_files"}))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {}
    assert "CRITICAL: policy load failed" in _critical_records(caplog)[0].message


def test_load_policy_entry_with_non_string_element_falls_back_to_empty(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({"claude-code": ["drive_list_files", 42]}))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {}
    assert "CRITICAL: policy load failed" in _critical_records(caplog)[0].message


def test_load_policy_unknown_tool_name_rejects_whole_file_not_just_the_bad_entry(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    # One typo ("drive_list_fils") among otherwise-valid entries for
    # TWO identities -- confirms whole-file-reject, not per-entry
    # tolerance: the second, entirely-valid identity's grant must NOT
    # survive either.
    path.write_text(json.dumps({
        "claude-code": ["drive_list_fils"],
        "other-agent": ["drive_read_file"],
    }))
    result = policy.load_policy(str(path), REAL_TOOLS)
    assert result == {}
    message = _critical_records(caplog)[0].message
    assert "CRITICAL: policy load failed" in message
    assert "drive_list_fils" in message
    assert "claude-code" in message


def test_load_policy_valid_file_logs_no_critical(tmp_path, caplog):
    caplog.set_level(logging.CRITICAL)
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({"claude-code": ["drive_list_files"]}))
    policy.load_policy(str(path), REAL_TOOLS)
    assert _critical_records(caplog) == []


def test_real_committed_policy_file_loads_cleanly():
    # The actual committed policy/allowlist.json, loaded against this
    # gateway's real registered tool names -- not a synthetic fixture.
    from zero_trust_mcp.tools import REGISTERED_TOOL_NAMES

    real_path = "policy/allowlist.json"
    result = policy.load_policy(real_path, REGISTERED_TOOL_NAMES)
    assert result == {"claude-code": frozenset({"drive_list_files", "drive_read_file"})}
