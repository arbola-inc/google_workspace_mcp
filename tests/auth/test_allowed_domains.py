"""WORKSPACE_MCP_ALLOWED_DOMAINS: Google Workspace domain allowlist for OAuth 2.1."""

import time

import httpx2
import pytest
from fastmcp import FastMCP
from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet
from key_value.aio.stores.memory import MemoryStore
from starlette.testclient import TestClient

import main
from auth import oauth_config
from auth.google_oauth_provider import GoogleProvider

_CLIENT_ID = "google-client"
_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


class _FakeGoogle:
    """Answers tokeninfo and userinfo the way Google does for one user."""

    def __init__(self, userinfo, userinfo_status=200):
        self.userinfo = userinfo
        self.userinfo_status = userinfo_status
        self.tokeninfo_calls = 0

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/tokeninfo":
            self.tokeninfo_calls += 1
            return httpx2.Response(
                200,
                json={
                    "aud": _CLIENT_ID,
                    "sub": "1234567890",
                    "scope": "openid https://www.googleapis.com/auth/userinfo.email",
                    "expires_in": "3600",
                    "email": "user@example.com",
                    "email_verified": "true",
                },
            )
        if request.url.path == "/oauth2/v2/userinfo":
            return httpx2.Response(self.userinfo_status, json=self.userinfo)
        return httpx2.Response(404)


async def _provider_with_bearer(fake_google, allowed_domains, **provider_kwargs):
    """Build a provider and a FastMCP bearer mapped to a stored Google token."""
    provider = GoogleProvider(
        client_id=_CLIENT_ID,
        client_secret="google-secret",
        base_url="https://mcp.example.test",
        required_scopes=["openid"],
        client_storage=MemoryStore(),
        jwt_signing_key="test-signing-key",
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(fake_google)),
        allowed_domains=allowed_domains,
        **provider_kwargs,
    )
    provider.get_routes("/mcp")

    now = time.time()
    await provider._upstream_token_store.put(
        key="upstream-id",
        value=UpstreamTokenSet(
            upstream_token_id="upstream-id",
            access_token="ya29.google-access",
            refresh_token=None,
            refresh_token_expires_at=None,
            expires_at=now + 3600,
            token_type="Bearer",
            scope="openid email",
            client_id="mcp-client",
            created_at=now,
        ),
        ttl=3600,
    )
    await provider._jti_mapping_store.put(
        key="access-jti",
        value=JTIMapping(
            jti="access-jti", upstream_token_id="upstream-id", created_at=now
        ),
        ttl=3600,
    )
    bearer = provider.jwt_issuer.issue_access_token(
        client_id="mcp-client", scopes=["openid"], jti="access-jti", expires_in=3600
    )
    return provider, bearer


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, []),
        (" Example.COM , other.org,, ", ["example.com", "other.org"]),
    ],
)
def test_config_parses_domain_list(monkeypatch, raw, expected):
    monkeypatch.setenv("MCP_ENABLE_OAUTH21", "true")
    if raw is None:
        monkeypatch.delenv("WORKSPACE_MCP_ALLOWED_DOMAINS", raising=False)
    else:
        monkeypatch.setenv("WORKSPACE_MCP_ALLOWED_DOMAINS", raw)
    assert oauth_config.OAuthConfig().allowed_domains == expected


@pytest.mark.parametrize("raw", ["", " ", ",", " , ,"])
def test_config_rejects_set_but_empty_domain_list(monkeypatch, raw):
    monkeypatch.setenv("MCP_ENABLE_OAUTH21", "true")
    monkeypatch.setenv("WORKSPACE_MCP_ALLOWED_DOMAINS", raw)
    with pytest.raises(ValueError, match="lists no domains"):
        oauth_config.OAuthConfig()


@pytest.mark.parametrize(
    "env",
    [
        {"MCP_ENABLE_OAUTH21": "false"},
        {"MCP_ENABLE_OAUTH21": "yes"},
        {"MCP_ENABLE_OAUTH21": "true", "EXTERNAL_OAUTH21_PROVIDER": "true"},
    ],
)
def test_config_rejects_modes_that_cannot_enforce_domains(monkeypatch, env):
    monkeypatch.delenv("EXTERNAL_OAUTH21_PROVIDER", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("WORKSPACE_MCP_ALLOWED_DOMAINS", "example.com")
    with pytest.raises(ValueError, match="WORKSPACE_MCP_ALLOWED_DOMAINS"):
        oauth_config.OAuthConfig()


def test_stdio_transport_rejects_domain_allowlist(monkeypatch):
    monkeypatch.setenv("MCP_ENABLE_OAUTH21", "true")
    monkeypatch.setenv("WORKSPACE_MCP_ALLOWED_DOMAINS", "example.com")
    oauth_config.reload_oauth_config()
    with pytest.raises(SystemExit):
        main.validate_allowed_domains_transport("stdio")
    main.validate_allowed_domains_transport("streamable-http")


@pytest.mark.asyncio
async def test_listed_domain_is_accepted():
    fake = _FakeGoogle({"email": "user@example.com", "hd": "Example.com"})
    provider, bearer = await _provider_with_bearer(fake, ["example.com"])
    token = await provider.verify_token(bearer)
    assert token is not None
    assert token.claims["email"] == "user@example.com"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "userinfo, status",
    [
        ({"email": "user@other.org", "hd": "other.org"}, 200),
        # A consumer account has no hd, whatever its email address says.
        ({"email": "user@example.com"}, 200),
        # userinfo failing must not let the token through.
        ({}, 500),
    ],
    ids=["other-domain", "no-hd", "userinfo-error"],
)
async def test_unlisted_or_unknown_domain_is_rejected(userinfo, status):
    fake = _FakeGoogle(userinfo, userinfo_status=status)
    provider, bearer = await _provider_with_bearer(fake, ["example.com"])
    assert await provider.verify_token(bearer) is None


@pytest.mark.asyncio
async def test_rejection_applies_to_cached_verifications():
    fake = _FakeGoogle({"email": "user@other.org", "hd": "other.org"})
    provider, bearer = await _provider_with_bearer(
        fake, ["example.com"], cache_ttl_seconds=300
    )
    assert await provider.verify_token(bearer) is None
    assert await provider.verify_token(bearer) is None
    assert fake.tokeninfo_calls == 1


@pytest.mark.asyncio
async def test_no_allowlist_keeps_existing_behaviour():
    fake = _FakeGoogle({"email": "user@gmail.com"})
    provider, bearer = await _provider_with_bearer(fake, None)
    assert await provider.verify_token(bearer) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "hosted_domain, expect_unauthorized", [("example.com", False), ("other.org", True)]
)
async def test_mcp_endpoint_enforces_allowlist(hosted_domain, expect_unauthorized):
    fake = _FakeGoogle({"email": "user@x", "hd": hosted_domain})
    provider, bearer = await _provider_with_bearer(fake, ["example.com"])
    app = FastMCP("allowed-domains-test", auth=provider).http_app()
    with TestClient(app, base_url="https://mcp.example.test") as client:
        response = client.post(
            "/mcp",
            json=_INITIALIZE,
            headers={
                "Authorization": f"Bearer {bearer}",
                "Accept": "application/json, text/event-stream",
            },
        )
    assert (response.status_code == 401) is expect_unauthorized
