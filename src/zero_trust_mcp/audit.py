"""
audit.py -- non-negotiable #3: full audit trail. Every tool-call
attempt, approved and denied, timestamped and identity-attributed.

Deliberately dumb and synchronous: one JSON Line per event, appended to
a real file, flushed immediately. A gateway's own audit trail must never
depend on something else (a batching buffer, a background flush thread)
that could lose an event if the process dies mid-run -- correctness
here matters more than throughput at this scale (a personal-use gateway
in front of two MCP servers, not a high-QPS production system).
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class AuditEvent:
    timestamp: str
    identity: str | None
    method: str
    tool_name: str | None
    decision: str
    """One of "allowed", "denied", "forwarding_error" -- never anything
    else. See AuditLogger.record()'s own validation.

    "denied" and "forwarding_error" are deliberately distinct values,
    not one "denied" value with two different reason strings: a policy
    denial (identity has no allow-list entry) and an operational
    forwarding failure (an *allowed* call whose real Drive/Slack
    backend call then failed -- timeout, HTTP error, expired
    credential) are different event types for correlation purposes --
    non-negotiable #4 eventually needs to tell "this identity is
    over-privileged" apart from "the backend had a hiccup," and a
    shared decision value with only reason-text prose to distinguish
    them would make that unreliable to query."""
    reason: str
    request_id: str | None = None


class AuditLogger:
    def __init__(self, log_path: str):
        self.log_path = log_path
        os.makedirs(os.path.dirname(os.path.abspath(log_path)) or ".", exist_ok=True)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        identity: str | None,
        method: str,
        tool_name: str | None,
        decision: str,
        reason: str,
        request_id: str | None = None,
    ) -> AuditEvent:
        if decision not in ("allowed", "denied", "forwarding_error"):
            raise ValueError(
                f"decision must be 'allowed', 'denied', or 'forwarding_error', got {decision!r}"
            )

        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            identity=identity,
            method=method,
            tool_name=tool_name,
            decision=decision,
            reason=reason,
            request_id=request_id,
        )
        line = json.dumps(asdict(event))
        with self._lock:
            with open(self.log_path, "a") as f:
                f.write(line + "\n")
                f.flush()
        return event
