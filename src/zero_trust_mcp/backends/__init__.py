"""
backends -- real outgoing calls to Drive/Slack for an *allowed*
tools/call.

This is the outgoing half of the OAuth story (gateway -> Drive/Slack).
It is deliberately separate from identity.py, which remains the
incoming half (agent -> gateway). The two modules share no state and
solve different problems: identity.py answers "which agent is
calling," this package answers "how does the gateway itself talk to
the real backend once a call is allowed." See docs/ARCHITECTURE.md.

## Failure shape

Every backend function raises BackendForwardingError (or the more
specific DriveTokenRefreshError) on any real failure -- timeout, HTTP
error status, malformed response, missing credential. tools.py's
handlers catch it themselves, via forwarding.run_forwarding_call() --
not ZeroTrustMiddleware, despite what this docstring said through
session 5. That assumption was wrong: the real mcp SDK's own
tool-dispatch machinery (MCPServer._handle_call_tool()) catches every
handler exception before it can ever reach middleware's try/except
around call_next(), so the exception has to be caught inside the
handler, before the SDK's own machinery ever sees it. See
forwarding.py's module docstring and docs/ARCHITECTURE.md's
non-negotiable #3 section (session 6) for the full investigation.
Never a silent allow, never an unaudited crash either way -- just
audited from a different call site than originally designed.
"""

from __future__ import annotations


class BackendForwardingError(Exception):
    """A real outgoing call to Drive/Slack failed. Caught centrally by
    ZeroTrustMiddleware and logged as a `forwarding_error` audit
    event."""


class DriveTokenRefreshError(BackendForwardingError):
    """Drive's OAuth access-token *refresh* itself failed -- revoked
    grant, expired/invalid refresh token, disabled API, deleted
    project -- as opposed to a single call failing after a successful
    refresh. This means the whole Drive integration is down until
    someone re-consents (see scripts/drive_oauth_setup.py), not that
    one call happened to error. forwarding.run_forwarding_call() gives
    this a distinguishable reason prefix in the audit log for exactly
    that reason, so the two operational stories don't get flattened
    into one generic "forwarding failed" bucket."""
