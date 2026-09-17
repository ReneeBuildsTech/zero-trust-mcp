"""
test_middleware.py -- validates ZeroTrustMiddleware's real decision
logic (deny-by-default, audit logging, tools/call-only enforcement)
without needing a live MCP connection. FakeContext/FakeRequest are
minimal stand-ins carrying only the attributes ZeroTrustMiddleware
actually reads (ctx.method, ctx.params, ctx.request.headers,
ctx.request_id) -- not a mock of the real ServerRequestContext's full
shape, which needs a live ServerSession to construct at all.
"""

import json
from dataclasses import dataclass, field

import pytest
from mcp_types import CallToolResult

from zero_trust_mcp import policy
from zero_trust_mcp.audit import AuditLogger
from zero_trust_mcp.backends import DriveTokenRefreshError
from zero_trust_mcp.middleware import ZeroTrustMiddleware, _GENERIC_FORWARDING_ERROR_MESSAGE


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


def _audit_rows(audit_logger):
    with open(audit_logger.log_path) as f:
        return [json.loads(line) for line in f]


async def _call_next_should_not_run(ctx):
    raise AssertionError("call_next should not have been invoked for a denied call")


@pytest.mark.anyio
async def test_tools_call_denied_by_default_returns_error_result(middleware, audit_logger, monkeypatch):
    monkeypatch.setattr(policy, "ALLOWED", {})
    ctx = FakeContext(
        method="tools/call",
        params={"name": "drive_list_files"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    with monkeypatch.context() as m:
        from zero_trust_mcp import identity
        m.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
        result = await middleware(ctx, _call_next_should_not_run)

    assert isinstance(result, CallToolResult)
    assert result.is_error is True

    rows = _audit_rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "denied"
    assert rows[0]["identity"] == "claude-code"
    assert rows[0]["tool_name"] == "drive_list_files"


@pytest.mark.anyio
async def test_tools_call_denied_when_no_identity_resolves(middleware, audit_logger):
    ctx = FakeContext(
        method="tools/call",
        params={"name": "drive_list_files"},
        request=FakeRequest(headers=FakeHeaders({})),
    )
    result = await middleware(ctx, _call_next_should_not_run)

    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    rows = _audit_rows(audit_logger)
    assert rows[0]["identity"] is None
    assert "no identity resolved" in rows[0]["reason"] or "no bearer" in rows[0]["reason"]


@pytest.mark.anyio
async def test_tools_call_allowed_when_real_allow_list_entry_matches(middleware, audit_logger, monkeypatch):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "drive_list_files"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next(ctx):
        return {"ok": True}

    result = await middleware(ctx, call_next)
    assert result == {"ok": True}

    rows = _audit_rows(audit_logger)
    assert rows[0]["decision"] == "allowed"
    assert rows[0]["identity"] == "claude-code"


@pytest.mark.anyio
async def test_non_tools_call_methods_are_not_policy_enforced_but_are_logged(middleware, audit_logger):
    ctx = FakeContext(method="tools/list", params=None, request=FakeRequest(headers=FakeHeaders({})))

    async def call_next(ctx):
        return {"tools": []}

    result = await middleware(ctx, call_next)
    assert result == {"tools": []}

    rows = _audit_rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["method"] == "tools/list"
    assert rows[0]["decision"] == "allowed"


@pytest.mark.anyio
async def test_no_request_object_resolves_to_no_identity_and_denies(middleware, audit_logger):
    ctx = FakeContext(method="tools/call", params={"name": "slack_post_message"}, request=None)
    result = await middleware(ctx, _call_next_should_not_run)

    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    rows = _audit_rows(audit_logger)
    assert rows[0]["identity"] is None


@pytest.mark.anyio
async def test_allowed_call_that_fails_forwarding_is_audited_as_forwarding_error_not_denied(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"slack_post_message"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "slack_post_message"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next_that_fails(ctx):
        raise RuntimeError("simulated Slack timeout")

    result = await middleware(ctx, call_next_that_fails)

    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    # The caller-facing message must be generic -- no raw exception text leaked.
    assert result.content[0].text == _GENERIC_FORWARDING_ERROR_MESSAGE
    assert "simulated Slack timeout" not in result.content[0].text

    rows = _audit_rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "forwarding_error"
    assert rows[0]["decision"] != "denied"
    # The full detail belongs in the audit log, not the caller-facing message.
    assert "simulated Slack timeout" in rows[0]["reason"]


@pytest.mark.anyio
async def test_drive_token_refresh_failure_gets_a_distinguishable_audit_reason(
    middleware, audit_logger, monkeypatch
):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "drive_list_files"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next_that_fails_refresh(ctx):
        raise DriveTokenRefreshError("refresh token revoked")

    result = await middleware(ctx, call_next_that_fails_refresh)

    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    assert result.content[0].text == _GENERIC_FORWARDING_ERROR_MESSAGE

    rows = _audit_rows(audit_logger)
    assert rows[0]["decision"] == "forwarding_error"
    assert "drive_token_refresh_failed" in rows[0]["reason"]
    assert "refresh token revoked" in rows[0]["reason"]


@pytest.fixture
def anyio_backend():
    return "asyncio"
