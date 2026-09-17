"""
test_backends_drive.py -- validates backends/drive.py's real token-
cache/refresh logic and API call wrapping against a fake httpx2
AsyncClient (no real network calls, no real Google credentials) --
proves the forwarding *logic* itself. The real live proof (an actual
Drive API call returning real data) is explicitly deferred to session
3, pending the real interactive Cloud Console + consent steps.
"""

from __future__ import annotations

import json
import time

import pytest

from zero_trust_mcp.backends import BackendForwardingError, DriveTokenRefreshError, drive


class FakeResponse:
    def __init__(self, json_data=None, text_data="", raise_exc=None):
        self._json_data = json_data if json_data is not None else {}
        self.text = text_data
        self._raise_exc = raise_exc

    def raise_for_status(self):
        if self._raise_exc is not None:
            raise self._raise_exc

    def json(self):
        return self._json_data


def make_fake_client(*, post_response=None, request_response=None, raise_on="none"):
    class FakeAsyncClient:
        def __init__(self, *, timeout):
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc_info):
            return False

        async def post(self, url, data=None, **kwargs):
            if raise_on == "post":
                raise RuntimeError("simulated refresh network failure")
            return post_response

        async def request(self, method, url, **kwargs):
            if raise_on == "request":
                raise RuntimeError("simulated api network failure")
            return request_response

    return FakeAsyncClient


@pytest.fixture
def cache_path(tmp_path, monkeypatch):
    path = tmp_path / "drive_token_cache.json"
    monkeypatch.setenv("ZTMCP_DRIVE_TOKEN_CACHE_PATH", str(path))
    monkeypatch.setenv("ZTMCP_DRIVE_CLIENT_ID", "real-client-id")
    monkeypatch.setenv("ZTMCP_DRIVE_CLIENT_SECRET", "real-client-secret")
    return path


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_uses_cached_access_token_without_refreshing_when_not_expired(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({
        "refresh_token": "real-refresh-token",
        "access_token": "still-valid-token",
        "expires_at": time.time() + 3600,
    }))
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": make_fake_client(raise_on="post")}))

    token = await drive._get_access_token()
    assert token == "still-valid-token"


@pytest.mark.anyio
async def test_refreshes_when_access_token_expired_and_writes_new_cache(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({
        "refresh_token": "real-refresh-token",
        "access_token": "expired-token",
        "expires_at": time.time() - 10,
    }))
    fake_client = make_fake_client(
        post_response=FakeResponse(json_data={"access_token": "new-token", "expires_in": 3600})
    )
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": fake_client}))

    token = await drive._get_access_token()
    assert token == "new-token"

    updated = json.loads(cache_path.read_text())
    assert updated["access_token"] == "new-token"
    assert updated["refresh_token"] == "real-refresh-token"


@pytest.mark.anyio
async def test_missing_cache_file_raises_drive_token_refresh_error(cache_path):
    with pytest.raises(DriveTokenRefreshError, match="no token cache"):
        await drive._get_access_token()


@pytest.mark.anyio
async def test_refresh_request_failure_raises_drive_token_refresh_error(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({"refresh_token": "real-refresh-token"}))
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": make_fake_client(raise_on="post")}))

    with pytest.raises(DriveTokenRefreshError, match="refresh request failed"):
        await drive._get_access_token()


@pytest.mark.anyio
async def test_refresh_response_missing_access_token_raises_drive_token_refresh_error(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({"refresh_token": "real-refresh-token"}))
    fake_client = make_fake_client(post_response=FakeResponse(json_data={"error": "invalid_grant"}))
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": fake_client}))

    with pytest.raises(DriveTokenRefreshError, match="no access_token"):
        await drive._get_access_token()


@pytest.mark.anyio
async def test_api_call_failure_raises_backend_forwarding_error_not_token_refresh_error(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({
        "refresh_token": "real-refresh-token",
        "access_token": "still-valid-token",
        "expires_at": time.time() + 3600,
    }))
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": make_fake_client(raise_on="request")}))

    with pytest.raises(BackendForwardingError) as excinfo:
        await drive.list_files("report")
    assert not isinstance(excinfo.value, DriveTokenRefreshError)


@pytest.mark.anyio
async def test_list_files_returns_real_shaped_result(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({
        "refresh_token": "real-refresh-token",
        "access_token": "still-valid-token",
        "expires_at": time.time() + 3600,
    }))
    fake_client = make_fake_client(
        request_response=FakeResponse(json_data={"files": [{"id": "1", "name": "a.txt"}]})
    )
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": fake_client}))

    result = await drive.list_files("a")
    assert result == [{"id": "1", "name": "a.txt"}]


@pytest.mark.anyio
async def test_read_file_returns_real_text_content(cache_path, monkeypatch):
    cache_path.write_text(json.dumps({
        "refresh_token": "real-refresh-token",
        "access_token": "still-valid-token",
        "expires_at": time.time() + 3600,
    }))
    fake_client = make_fake_client(request_response=FakeResponse(text_data="real file content"))
    monkeypatch.setattr(drive, "httpx", type("X", (), {"AsyncClient": fake_client}))

    result = await drive.read_file("file-id-1")
    assert result == "real file content"


def test_query_literal_escaping_prevents_query_syntax_breakage():
    assert drive._escape_query_literal("O'Brien") == "O\\'Brien"
    assert drive._escape_query_literal(r"back\slash") == r"back\\slash"
