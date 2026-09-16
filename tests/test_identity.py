import json

import pytest

from zero_trust_mcp import identity


@pytest.fixture(autouse=True)
def real_token_map(monkeypatch):
    monkeypatch.setattr(
        identity,
        "AGENT_TOKENS",
        {"real-secret-token-abc123": "claude-code"},
    )


def test_valid_bearer_token_resolves_to_real_identity():
    assert identity.resolve_identity("Bearer real-secret-token-abc123") == "claude-code"


def test_unrecognized_token_resolves_to_none():
    assert identity.resolve_identity("Bearer some-other-token") is None


def test_missing_header_resolves_to_none():
    assert identity.resolve_identity(None) is None
    assert identity.resolve_identity("") is None


def test_non_bearer_scheme_resolves_to_none():
    assert identity.resolve_identity("Basic real-secret-token-abc123") is None


def test_malformed_header_resolves_to_none():
    assert identity.resolve_identity("Bearer") is None
    assert identity.resolve_identity("real-secret-token-abc123") is None


def test_load_agent_tokens_parses_real_env_var(monkeypatch):
    monkeypatch.setenv(
        "ZTMCP_AGENT_TOKENS",
        json.dumps({"tok-1": "identity-1", "tok-2": "identity-2"}),
    )
    assert identity._load_agent_tokens() == {"tok-1": "identity-1", "tok-2": "identity-2"}


def test_load_agent_tokens_empty_when_env_var_unset(monkeypatch):
    monkeypatch.delenv("ZTMCP_AGENT_TOKENS", raising=False)
    assert identity._load_agent_tokens() == {}
