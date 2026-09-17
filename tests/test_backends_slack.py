"""
test_backends_slack.py -- validates backends/slack.py's real success
and failure paths against a fake AsyncWebClient (no real network
calls) -- proves the forwarding *logic* (request shape, error
wrapping into BackendForwardingError) without needing a real Slack
app/token. The real live proof (an actual message landing in a real
Slack workspace) is separate and depends on a real fresh app existing.
"""

import pytest

from zero_trust_mcp.backends import BackendForwardingError, slack


class FakeAsyncWebClient:
    def __init__(self, *, token, timeout):
        self.token = token
        self.timeout = timeout

    async def chat_postMessage(self, *, channel, text):
        return {"ok": True, "channel": channel, "ts": "123.456"}

    async def conversations_open(self, *, users):
        return {"channel": {"id": "D123"}}

    async def conversations_history(self, *, channel, limit):
        return {"messages": [{"user": "U1", "text": "hi", "ts": "1.0"}][:limit]}


class FailingAsyncWebClient(FakeAsyncWebClient):
    async def chat_postMessage(self, *, channel, text):
        raise RuntimeError("simulated network failure")

    async def conversations_open(self, *, users):
        raise RuntimeError("simulated network failure")


@pytest.fixture(autouse=True)
def real_token_env(monkeypatch):
    monkeypatch.setenv("ZTMCP_SLACK_BOT_TOKEN", "xoxb-real-fake-for-test")


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_post_message_success(monkeypatch):
    monkeypatch.setattr(slack, "AsyncWebClient", FakeAsyncWebClient)
    result = await slack.post_message("C123", "hello")
    assert result == {"ok": True, "channel": "C123", "ts": "123.456"}


@pytest.mark.anyio
async def test_post_message_wraps_failure_as_backend_forwarding_error(monkeypatch):
    monkeypatch.setattr(slack, "AsyncWebClient", FailingAsyncWebClient)
    with pytest.raises(BackendForwardingError, match="simulated network failure"):
        await slack.post_message("C123", "hello")


@pytest.mark.anyio
async def test_read_dm_history_success(monkeypatch):
    monkeypatch.setattr(slack, "AsyncWebClient", FakeAsyncWebClient)
    result = await slack.read_dm_history("U1", limit=1)
    assert result == [{"user": "U1", "text": "hi", "ts": "1.0"}]


@pytest.mark.anyio
async def test_read_dm_history_wraps_failure_as_backend_forwarding_error(monkeypatch):
    monkeypatch.setattr(slack, "AsyncWebClient", FailingAsyncWebClient)
    with pytest.raises(BackendForwardingError, match="simulated network failure"):
        await slack.read_dm_history("U1")


@pytest.mark.anyio
async def test_missing_token_raises_backend_forwarding_error(monkeypatch):
    monkeypatch.delenv("ZTMCP_SLACK_BOT_TOKEN", raising=False)
    with pytest.raises(BackendForwardingError, match="ZTMCP_SLACK_BOT_TOKEN"):
        await slack.post_message("C123", "hello")


def test_client_uses_explicit_timeout(monkeypatch):
    monkeypatch.setattr(slack, "AsyncWebClient", FakeAsyncWebClient)
    client = slack._client()
    assert client.timeout == slack._TIMEOUT_SECONDS
    assert slack._TIMEOUT_SECONDS is not None
