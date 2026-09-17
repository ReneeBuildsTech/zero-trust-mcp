#!/usr/bin/env python3
"""
drive_oauth_setup.py -- one-time interactive Drive OAuth consent flow.

Run this once, manually, after registering a real OAuth client under a
fresh, dedicated GCP project (Cloud Console -> APIs & Services ->
Credentials -> Create OAuth client ID -> Desktop app) and enabling the
Drive API on that project. Not run by the gateway itself, and not
covered by this session's live proof -- deferred to session 3, since it
needs real Cloud Console steps only Renee can do.

## Why manual copy-paste, not an automatic loopback server

This host is typically reached over VS Code Remote-SSH, not a local
GUI browser. The common "automatic" flow
(google_auth_oauthlib.flow.InstalledAppFlow.run_local_server()) expects
the browser completing consent to be on the *same* machine as the
temporary local redirect server it spins up here -- unreliable to
depend on over a remote session. This script instead prints a real
authorization URL for you to open in *any* browser, and asks you to
paste back the resulting authorization code -- one extra manual step,
works regardless of where your browser actually is.

Requires ZTMCP_DRIVE_CLIENT_ID / ZTMCP_DRIVE_CLIENT_SECRET /
ZTMCP_DRIVE_TOKEN_CACHE_PATH already set (see .env.example). Writes the
real refresh_token (plus an initial access_token/expiry) to the cache
file backends/drive.py reads from on every call.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse

import httpx2 as httpx

_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_TOKEN_URL = "https://oauth2.googleapis.com/token"
_REDIRECT_URI = "urn:ietf:wg:oauth:2.0:oob"
_SCOPE = "https://www.googleapis.com/auth/drive"
"""Full read/write Drive scope, not drive.readonly: drive_share_file
needs permissions-management access, and Google Drive OAuth has no
narrower scope that covers sharing alone. This is the OUTER bound of
what the gateway's own credential can do -- the per-identity policy in
policy.py, not a narrower OAuth scope, is what actually stops a given
agent identity from invoking drive_share_file. Google doesn't support
per-caller sub-scoping of a single delegated token, so that
enforcement has to live in policy, matching this project's own
non-negotiable #1 design."""


def main() -> None:
    client_id = os.environ.get("ZTMCP_DRIVE_CLIENT_ID")
    client_secret = os.environ.get("ZTMCP_DRIVE_CLIENT_SECRET")
    cache_path = os.environ.get("ZTMCP_DRIVE_TOKEN_CACHE_PATH")
    if not (client_id and client_secret and cache_path):
        print(
            "ZTMCP_DRIVE_CLIENT_ID / ZTMCP_DRIVE_CLIENT_SECRET / "
            "ZTMCP_DRIVE_TOKEN_CACHE_PATH must all be set first (see .env.example).",
            file=sys.stderr,
        )
        sys.exit(1)

    params = {
        "client_id": client_id,
        "redirect_uri": _REDIRECT_URI,
        "response_type": "code",
        "scope": _SCOPE,
        "access_type": "offline",
        "prompt": "consent",
    }
    auth_url = f"{_AUTH_URL}?{urllib.parse.urlencode(params)}"

    print("1. Open this URL in any browser and complete consent:\n")
    print(f"   {auth_url}\n")
    print("2. Google will show an authorization code on the page. Paste it below.\n")
    code = input("Authorization code: ").strip()

    response = httpx.post(
        _TOKEN_URL,
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": _REDIRECT_URI,
            "grant_type": "authorization_code",
        },
    )
    response.raise_for_status()
    payload = response.json()

    refresh_token = payload.get("refresh_token")
    if not refresh_token:
        print(
            "No refresh_token in the response -- Google only issues one on the "
            "*first* consent for a given client+account. If you're re-running "
            "this, revoke prior access at myaccount.google.com/permissions and "
            "try again.",
            file=sys.stderr,
        )
        sys.exit(1)

    cache = {
        "refresh_token": refresh_token,
        "access_token": payload.get("access_token"),
        "expires_at": time.time() + payload.get("expires_in", 3600),
    }
    os.makedirs(os.path.dirname(os.path.abspath(cache_path)) or ".", exist_ok=True)
    with open(cache_path, "w") as f:
        json.dump(cache, f)

    print(f"\nWrote real Drive OAuth credentials to {cache_path}. Done.")


if __name__ == "__main__":
    main()
