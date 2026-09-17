"""
test_forwarding_integration.py -- the real seam between
ZeroTrustMiddleware (allowed/denied) and forwarding.run_forwarding_call()
(forwarding failures), exercised together against one shared, real
AuditLogger -- exactly the boundary session 6's bug lived at (a
policy-allowed call whose real backend call failed was audited as
"allowed"). Confirms exactly one audit row per request across every
path: success, each failure type, and denial -- not just that the
right row exists with the right content, but that no path produces
zero rows or two.
"""

import json
from dataclasses import dataclass

import pytest

from zero_trust_mcp import policy
from zero_trust_mcp.audit import AuditLogger
from zero_trust_mcp.backends import BackendForwardingError, DriveTokenRefreshError
from zero_trust_mcp.forwarding import run_forwarding_call
from zero_trust_mcp.middleware import ZeroTrustMiddleware


class FakeHeaders(dict):
    def get(self, key, default=None):
        return super().get(key.lower(), default)


@dataclass
class FakeRequest:
    headers: FakeHeaders


@dataclass
class FakeContext:
    method: str
    params: dict | None = None
    request: FakeRequest | None = None
    request_id: str | None = "1"


@pytest.fixture
def audit_logger(tmp_path):
    return AuditLogger(str(tmp_path / "audit.jsonl"))


@pytest.fixture
def middleware(audit_logger):
    return ZeroTrustMiddleware(audit_logger)


def _rows(audit_logger):
    with open(audit_logger.log_path) as f:
        return [json.loads(line) for line in f]


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _allowed_ctx(tool_name):
    return FakeContext(
        method="tools/call",
        params={"name": tool_name},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )


async def _succeed():
    return {"ok": True}


async def _fail_backend():
    raise BackendForwardingError("Slack chat.postMessage failed: timeout")


async def _fail_refresh():
    raise DriveTokenRefreshError("refresh token revoked")


async def _fail_unexpected():
    raise ValueError("a genuine bug")


@pytest.mark.anyio
async def test_success_produces_exactly_one_allowed_row(middleware, audit_logger, monkeypatch):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})

    async def call_next(ctx):
        return await run_forwarding_call(
            audit_logger, identity="claude-code", tool_name="drive_list_files",
            request_id="1", call=_succeed(),
        )

    result = await middleware(_allowed_ctx("drive_list_files"), call_next)
    assert result == {"ok": True}

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "allowed"


@pytest.mark.anyio
async def test_backend_forwarding_error_produces_exactly_one_forwarding_error_row(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"slack_post_message"})})

    async def call_next(ctx):
        return await run_forwarding_call(
            audit_logger, identity="claude-code", tool_name="slack_post_message",
            request_id="1", call=_fail_backend(),
        )

    result = await middleware(_allowed_ctx("slack_post_message"), call_next)
    assert result.is_error is True

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert "forwarding_failed" in rows[0]["reason"]


@pytest.mark.anyio
async def test_drive_token_refresh_error_produces_exactly_one_forwarding_error_row(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})

    async def call_next(ctx):
        return await run_forwarding_call(
            audit_logger, identity="claude-code", tool_name="drive_list_files",
            request_id="1", call=_fail_refresh(),
        )

    result = await middleware(_allowed_ctx("drive_list_files"), call_next)
    assert result.is_error is True

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert "drive_token_refresh_failed" in rows[0]["reason"]


@pytest.mark.anyio
async def test_unexpected_exception_produces_exactly_one_forwarding_error_row(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_read_file"})})

    async def call_next(ctx):
        return await run_forwarding_call(
            audit_logger, identity="claude-code", tool_name="drive_read_file",
            request_id="1", call=_fail_unexpected(),
        )

    result = await middleware(_allowed_ctx("drive_read_file"), call_next)
    assert result.is_error is True

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert "unexpected_error" in rows[0]["reason"]


@pytest.mark.anyio
async def test_denial_produces_exactly_one_denied_row_and_never_invokes_call_next(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {})

    async def call_next_should_not_run(ctx):
        raise AssertionError("call_next must not run for a denied call")

    result = await middleware(_allowed_ctx("drive_list_files"), call_next_should_not_run)
    assert result.is_error is True

    rows = _rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "denied"
