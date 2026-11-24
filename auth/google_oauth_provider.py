"""Google OAuth defaults independent of protocol-level token requirements."""

import logging
from collections.abc import Sequence
from typing import Any, Optional

from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.providers.google import GoogleProvider as _GoogleProvider
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull

logger = logging.getLogger(__name__)


class GoogleProvider(_GoogleProvider):
    def __init__(
        self, *args: Any, allowed_domains: Optional[Sequence[str]] = None, **kwargs
    ):
        super().__init__(*args, **kwargs)
        self._allowed_domains = frozenset(d.lower() for d in allowed_domains or ())

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        # FastMCP falls back to required_scopes for scope-less authorization,
        # even when DCR/CIMD defaults advertise the enabled Workspace scopes.
        # Keep bearer validation minimal while requesting the configured defaults.
        # An explicit scope selection must remain the client's choice.
        if not params.scopes:
            params = params.model_copy(
                update={"scopes": self._default_scope_str.split()}
            )
        return await super().authorize(client, params)

    async def load_access_token(self, token: str) -> AccessToken | None:  # type: ignore[override]
        access_token = await super().load_access_token(token)
        if access_token is None or not self._allowed_domains:
            return access_token
        # Every bearer check resolves here, including cached verifications, so
        # the domain is re-checked on each request. Google reports the Workspace
        # domain as ``hd`` in userinfo; consumer accounts have none, and the
        # email suffix is not proof of membership, so a missing ``hd`` (which
        # includes a failed userinfo call) is a denial.
        user_data = (access_token.claims or {}).get("google_user_data") or {}
        hosted_domain = str(user_data.get("hd") or "").lower()
        if hosted_domain not in self._allowed_domains:
            logger.warning(
                "OAuth 2.1: rejected token for hosted domain %r; "
                "not in WORKSPACE_MCP_ALLOWED_DOMAINS",
                hosted_domain or None,
            )
            return None
        return access_token
