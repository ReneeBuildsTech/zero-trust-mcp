import pytest

from zero_trust_mcp import policy


def test_real_v1_state_is_empty_and_denies_everything():
    # Not a placeholder -- this IS the real, correct v1 state (see
    # policy.py's own module docstring). If this ever stops being
    # empty, it means real policy rules were added; this test should
    # be updated deliberately at that point, not silently pass either way.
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
