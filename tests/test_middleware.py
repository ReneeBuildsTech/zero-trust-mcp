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
from mcp_types import CallToolResult, TextContent

from zero_trust_mcp import policy
from zero_trust_mcp.audit import AuditLogger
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


def _audit_rows(audit_logger):
    try:
        with open(audit_logger.log_path) as f:
            return [json.loads(line) for line in f]
    except FileNotFoundError:
        return []  # no record() call has happened yet -- zero rows, not an error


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
async def test_allowed_call_whose_wire_result_is_error_is_not_double_logged(middleware, audit_logger, monkeypatch):
    # Simulates what call_next() ACTUALLY returns in the real system for
    # a tools/call request -- confirmed live, not assumed: ServerRunner
    # ._inner (mcp/server/runner.py) serializes the handler's
    # CallToolResult into a plain wire dict (model_dump(by_alias=True))
    # *inside* the middleware chain, before call_next() ever returns to
    # us. So the real shape is a dict with the wire key "isError"
    # (camelCase) -- not a CallToolResult object with an is_error
    # attribute. An earlier version of this test (and the code it
    # tested) used a fake call_next returning a CallToolResult object
    # directly, which does not match reality and let a real double-
    # logging bug pass every unit test while still happening live. See
    # _result_is_error()'s docstring in middleware.py.
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"slack_post_message"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "slack_post_message"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next_returns_wire_error_dict(ctx):
        return {"content": [{"type": "text", "text": "some generic error"}], "isError": True}

    result = await middleware(ctx, call_next_returns_wire_error_dict)

    assert result == {"content": [{"type": "text", "text": "some generic error"}], "isError": True}
    assert _audit_rows(audit_logger) == []


@pytest.mark.anyio
async def test_allowed_call_whose_wire_result_succeeds_still_logs_allowed(middleware, audit_logger, monkeypatch):
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"drive_list_files"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "drive_list_files"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next_returns_wire_success_dict(ctx):
        return {"content": [{"type": "text", "text": "ok"}], "isError": False}

    result = await middleware(ctx, call_next_returns_wire_success_dict)

    assert result == {"content": [{"type": "text", "text": "ok"}], "isError": False}
    rows = _audit_rows(audit_logger)
    assert len(rows) == 1
    assert rows[0]["decision"] == "allowed"


@pytest.mark.anyio
async def test_allowed_call_whose_wire_result_has_no_iserror_key_logs_allowed(middleware, audit_logger, monkeypatch):
    # Matches an existing, older test's shape (call_next returning a
    # plain {"ok": True} with no "isError" key at all) -- confirms the
    # missing-key default (False) is correct, not just the explicit-
    # False case above.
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
    assert len(rows) == 1
    assert rows[0]["decision"] == "allowed"


@pytest.mark.anyio
async def test_result_is_error_also_handles_a_bare_calltoolresult_object_defensively(
    middleware, audit_logger, monkeypatch
):
    # _result_is_error() checks both shapes -- this confirms the object
    # branch (getattr) still works too, in case some caller ever
    # bypasses the real serialization step (as this gateway's own
    # unit-only tests, and forwarding.run_forwarding_call() invoked
    # directly, both do).
    from zero_trust_mcp import identity
    monkeypatch.setattr(identity, "AGENT_TOKENS", {"real-token": "claude-code"})
    monkeypatch.setattr(policy, "ALLOWED", {"claude-code": frozenset({"slack_post_message"})})

    ctx = FakeContext(
        method="tools/call",
        params={"name": "slack_post_message"},
        request=FakeRequest(headers=FakeHeaders({"authorization": "Bearer real-token"})),
    )

    async def call_next_returns_object(ctx):
        return CallToolResult(content=[TextContent(type="text", text="err")], is_error=True)

    result = await middleware(ctx, call_next_returns_object)

    assert isinstance(result, CallToolResult)
    assert _audit_rows(audit_logger) == []


@pytest.fixture
def anyio_backend():
    return "asyncio"
