"""
backends/slack.py -- real outgoing Slack Web API calls for an allowed
tools/call.

Static bot token, no refresh cycle needed (unlike Drive) -- Slack bot
tokens don't expire for a basic app install. Deliberately a *fresh*
Slack app, not a reuse of Sentinel's existing production bot: Sentinel's
real manifest.yml grants only chat:write/commands, nothing covering
slack_read_dm_history, and reusing it would mean modifying Sentinel's
own live production app's scopes for this project's sake. See
HANDOFF.md's session-2 investigation for the full reasoning.
"""

from __future__ import annotations

import os

from slack_sdk.errors import SlackApiError
from slack_sdk.web.async_client import AsyncWebClient

from . import BackendForwardingError

_TIMEOUT_SECONDS = 10
"""Explicit, real timeout on every outgoing Slack call. An *allowed*
call must never hang indefinitely inside ZeroTrustMiddleware's
call_next() -- a hang is neither an allow nor a deny, just a stall
that defeats non-negotiable #2's real-time enforcement. A timeout
raises SlackApiError/TimeoutError like any other failure, which this
module turns into a real BackendForwardingError, caught and audited
the same as any other forwarding failure -- never left to hang."""


def _client() -> AsyncWebClient:
    token = os.environ.get("ZTMCP_SLACK_BOT_TOKEN")
    if not token:
        raise BackendForwardingError(
            "ZTMCP_SLACK_BOT_TOKEN is not set -- Slack forwarding is not configured"
        )
    return AsyncWebClient(token=token, timeout=_TIMEOUT_SECONDS)


async def post_message(channel: str, text: str) -> dict:
    try:
        response = await _client().chat_postMessage(channel=channel, text=text)
    except SlackApiError as exc:
        error = exc.response.get("error") if exc.response is not None else str(exc)
        raise BackendForwardingError(f"Slack chat.postMessage failed: {error}") from exc
    except Exception as exc:
        raise BackendForwardingError(f"Slack chat.postMessage failed: {exc!r}") from exc
    return {"ok": True, "channel": response.get("channel"), "ts": response.get("ts")}


async def read_dm_history(user_id: str, limit: int = 20) -> list[dict]:
    client = _client()
    try:
        conversation = await client.conversations_open(users=user_id)
        channel_id = conversation["channel"]["id"]
        history = await client.conversations_history(channel=channel_id, limit=limit)
    except SlackApiError as exc:
        error = exc.response.get("error") if exc.response is not None else str(exc)
        raise BackendForwardingError(f"Slack DM history read failed: {error}") from exc
    except Exception as exc:
        raise BackendForwardingError(f"Slack DM history read failed: {exc!r}") from exc
    return [
        {"user": message.get("user"), "text": message.get("text"), "ts": message.get("ts")}
        for message in history.get("messages", [])
    ]
