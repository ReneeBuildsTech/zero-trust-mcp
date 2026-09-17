"""
backends/drive.py -- real outgoing Google Drive API calls for an
allowed tools/call.

Real 3-legged user OAuth, not a service account: the target Google
account is personal Gmail, not Workspace, so domain-wide delegation
isn't available. Registered under a fresh, dedicated GCP project --
not an existing MIG/Sentinel project -- same separate-identity-boundary
reasoning as the fresh Slack app (see HANDOFF.md).

Uses httpx2 directly against Drive's REST API and Google's OAuth token
endpoint rather than the google-api-python-client SDK, matching this
portfolio's general preference for direct API calls over a heavy
client library (e.g. aws_client.py/gcp_client.py elsewhere in this
portfolio call cloud APIs directly rather than through a thick SDK
layer).

## Token cache, not a per-call interactive flow

The one-time interactive consent flow (scripts/drive_oauth_setup.py,
manual copy-paste of the authorization code -- chosen over an
automatic loopback-server flow because this host is typically reached
over VS Code Remote-SSH, not a local browser) produces a long-lived
refresh_token, written to ZTMCP_DRIVE_TOKEN_CACHE_PATH. This module
never re-runs that interactive flow; it exchanges the cached
refresh_token for a short-lived access_token as needed and rewrites
the same cache file with the new access_token + expiry.

ZTMCP_DRIVE_TOKEN_CACHE_PATH is documented in .env.example as an
*absolute* path deliberately -- a relative path resolves against
whatever directory the process happens to be started from, which
changes once this runs as a systemd service with its own
WorkingDirectory (not being built this session, but the path shape is
chosen now so it doesn't need retrofitting later).
"""

from __future__ import annotations

import json
import os
import time

import httpx2 as httpx

from . import BackendForwardingError, DriveTokenRefreshError

_TIMEOUT_SECONDS = 10.0
"""Explicit, real timeout on every outgoing Drive call (token refresh
and API calls alike) -- same reasoning as backends/slack.py's
_TIMEOUT_SECONDS: an allowed call must never hang indefinitely inside
middleware's call_next(), or real-time enforcement (non-negotiable #2)
is silently defeated by a stall that's neither an allow nor a deny."""

_TOKEN_URL = "https://oauth2.googleapis.com/token"
_DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
_EXPIRY_SKEW_SECONDS = 60


def _cache_path() -> str:
    path = os.environ.get("ZTMCP_DRIVE_TOKEN_CACHE_PATH")
    if not path:
        raise BackendForwardingError(
            "ZTMCP_DRIVE_TOKEN_CACHE_PATH is not set -- Drive forwarding is not configured"
        )
    return path


def _load_cache() -> dict:
    path = _cache_path()
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError as exc:
        raise DriveTokenRefreshError(
            f"no token cache at {path} -- run scripts/drive_oauth_setup.py's "
            "one-time consent flow first"
        ) from exc
    except (json.JSONDecodeError, OSError) as exc:
        raise DriveTokenRefreshError(f"token cache at {path} is unreadable/corrupt: {exc!r}") from exc


def _write_cache(data: dict) -> None:
    with open(_cache_path(), "w") as f:
        json.dump(data, f)


async def _get_access_token() -> str:
    cache = _load_cache()
    if cache.get("access_token") and cache.get("expires_at", 0) > time.time() + _EXPIRY_SKEW_SECONDS:
        return cache["access_token"]

    client_id = os.environ.get("ZTMCP_DRIVE_CLIENT_ID")
    client_secret = os.environ.get("ZTMCP_DRIVE_CLIENT_SECRET")
    refresh_token = cache.get("refresh_token")
    if not (client_id and client_secret and refresh_token):
        raise DriveTokenRefreshError(
            "missing client_id/client_secret/refresh_token -- Drive OAuth is not fully configured"
        )

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
            response = await client.post(
                _TOKEN_URL,
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )
        response.raise_for_status()
    except Exception as exc:
        raise DriveTokenRefreshError(f"access-token refresh request failed: {exc!r}") from exc

    payload = response.json()
    access_token = payload.get("access_token")
    expires_in = payload.get("expires_in", 3600)
    if not access_token:
        raise DriveTokenRefreshError(f"refresh response had no access_token: {payload!r}")

    cache["access_token"] = access_token
    cache["expires_at"] = time.time() + expires_in
    _write_cache(cache)
    return access_token


async def _authed_request(method: str, url: str, **kwargs) -> httpx.Response:
    token = await _get_access_token()
    headers = kwargs.pop("headers", {})
    headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS) as client:
            response = await client.request(method, url, headers=headers, **kwargs)
        response.raise_for_status()
    except DriveTokenRefreshError:
        raise
    except Exception as exc:
        raise BackendForwardingError(f"Drive API request failed: {exc!r}") from exc
    return response


def _escape_query_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


async def list_files(query: str = "") -> list[dict]:
    params: dict[str, object] = {"pageSize": 25, "fields": "files(id,name,mimeType)"}
    if query:
        params["q"] = f"name contains '{_escape_query_literal(query)}'"
    response = await _authed_request("GET", f"{_DRIVE_API_BASE}/files", params=params)
    return response.json().get("files", [])


async def read_file(file_id: str) -> str:
    response = await _authed_request(
        "GET", f"{_DRIVE_API_BASE}/files/{file_id}", params={"alt": "media"}
    )
    return response.text


async def share_file(file_id: str, email: str, role: str = "reader") -> dict:
    response = await _authed_request(
        "POST",
        f"{_DRIVE_API_BASE}/files/{file_id}/permissions",
        json={"type": "user", "role": role, "emailAddress": email},
    )
    return response.json()
