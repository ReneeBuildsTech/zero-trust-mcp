"""
test_forwarding.py -- run_forwarding_call() in isolation: the one
shared place a real backend failure gets caught and audited (session
6's fix for the forwarding_error reachability bug -- see
docs/ARCHITECTURE.md's non-negotiable #3 section). Every real tool
handler in tools.py routes through this same function rather than
hand-writing its own try/except.
"""

import json

import pytest

from zero_trust_mcp.audit import AuditLogger
from zero_trust_mcp.backends import BackendForwardingError, DriveTokenRefreshError
from zero_trust_mcp.forwarding import GENERIC_FORWARDING_ERROR_MESSAGE, run_forwarding_call


@pytest.fixture
def audit_logger(tmp_path):
    return AuditLogger(str(tmp_path / "audit.jsonl"))


def _rows(audit_logger):
    try:
        with open(audit_logger.log_path) as f:
            return [json.loads(line) for line in f]
    except FileNotFoundError:
        return []  # no record() call has happened yet -- zero rows, not an error


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def _succeed():
    return {"ok": True}


async def _fail_backend():
    raise BackendForwardingError("Slack chat.postMessage failed: timeout")


async def _fail_refresh():
    raise DriveTokenRefreshError("refresh token revoked")


async def _fail_unexpected():
    raise ValueError("a genuine bug, not a known backend failure type")


@pytest.mark.anyio
async def test_success_returns_real_result_and_logs_nothing_itself(audit_logger):
    # No audit row here -- ZeroTrustMiddleware logs "allowed" once
    # call_next() returns with is_error false. Logging here too would
    # double-log the request.
    result = await run_forwarding_call(
        audit_logger, identity="claude-code", tool_name="drive_list_files",
        request_id="1", call=_succeed(),
    )
    assert result == {"ok": True}
    assert _rows(audit_logger) == []


@pytest.mark.anyio
async def test_backend_forwarding_error_logs_exactly_one_row_and_returns_generic_result(audit_logger):
    result = await run_forwarding_call(
        audit_logger, identity="claude-code", tool_name="slack_post_message",
        request_id="1", call=_fail_backend(),
    )
    assert result.is_error is True
    assert result.content[0].text == GENERIC_FORWARDING_ERROR_MESSAGE
    assert "timeout" not in result.content[0].text  # no raw detail leaked to the caller

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert rows[0]["identity"] == "claude-code"
    assert rows[0]["tool_name"] == "slack_post_message"
    assert rows[0]["request_id"] == "1"
    assert "forwarding_failed" in rows[0]["reason"]
    assert "timeout" in rows[0]["reason"]  # full detail belongs in the audit log


@pytest.mark.anyio
async def test_drive_token_refresh_error_gets_a_distinguishable_reason(audit_logger):
    result = await run_forwarding_call(
        audit_logger, identity="claude-code", tool_name="drive_list_files",
        request_id="1", call=_fail_refresh(),
    )
    assert result.is_error is True
    assert result.content[0].text == GENERIC_FORWARDING_ERROR_MESSAGE

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert "drive_token_refresh_failed" in rows[0]["reason"]
    assert "refresh token revoked" in rows[0]["reason"]


@pytest.mark.anyio
async def test_unexpected_exception_is_still_caught_logged_and_never_silently_allowed(audit_logger):
    # Not one of the two known backend-failure types -- confirms the
    # bare `except Exception` fallback: a genuine bug must still be
    # caught, audited, and turned into a safe result, never fall
    # through to the old broken "silently allowed" behavior just
    # because it doesn't match a known type.
    result = await run_forwarding_call(
        audit_logger, identity="claude-code", tool_name="drive_read_file",
        request_id="1", call=_fail_unexpected(),
    )
    assert result.is_error is True
    assert result.content[0].text == GENERIC_FORWARDING_ERROR_MESSAGE
    assert "genuine bug" not in result.content[0].text

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert "unexpected_error" in rows[0]["reason"]
    assert "genuine bug" in rows[0]["reason"]
