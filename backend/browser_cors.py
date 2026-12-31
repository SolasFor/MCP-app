"""Narrow browser interoperability for an explicitly enrolled Naolite origin.

Authentication remains with the MCP SDK. Use the operator's configured public
URL for Host matching; never infer the expected hostname from request headers.
"""

from urllib.parse import urlsplit

from mcp.server.auth.json_response import PydanticJSONResponse
from mcp.server.auth.routes import build_metadata
from mcp.server.auth.settings import AuthSettings, RevocationOptions
from starlette.datastructures import Headers
from starlette.middleware.cors import CORSMiddleware

_ORIGIN = "https://naolite.com"
_AUTH_METADATA = "/.well-known/oauth-authorization-server"
_METHODS = ("GET", "POST", "DELETE")
_HEADERS = ("Authorization", "Content-Type", "Accept", "MCP-Protocol-Version", "MCP-Session-Id", "Last-Event-ID")


def _public_client_metadata(auth: AuthSettings | None):
    """Describe existing SDK support without changing registration or validation."""
    if auth is None or auth.client_registration_options is None or not auth.client_registration_options.enabled:
        return None
    metadata = build_metadata(
        auth.issuer_url,
        auth.service_documentation_url,
        auth.client_registration_options,
        auth.revocation_options or RevocationOptions(),
        supports_identity_assertion=auth.identity_assertion_enabled,
    )
    methods = metadata.token_endpoint_auth_methods_supported or []
    metadata.token_endpoint_auth_methods_supported = list(dict.fromkeys([*methods, "none"]))
    return metadata


class NaoliteEndpointCors:
    """Expose the SDK challenge only on the enrolled browser transport."""

    def __init__(self, app, *, public_url, approved_origins, oauth_auth: AuthSettings | None = None):
        self.app = app
        # The server validates public_url before installing middleware.
        target = urlsplit(public_url)
        host = target.hostname or ""
        literal = f"[{host}]" if ":" in host else host
        self.hosts = (
            {literal, f"{literal}:443"}
            if host and target.scheme == "https" and target.port in (None, 443)
            and target.path == "/mcp" and _ORIGIN in approved_origins
            else set()
        )
        self.oauth_metadata = _public_client_metadata(oauth_auth) if self.hosts else None
        self.cors = CORSMiddleware(
            app, allow_origins=[_ORIGIN], allow_methods=list(_METHODS), allow_headers=list(_HEADERS),
            allow_credentials=False, expose_headers=["WWW-Authenticate", "MCP-Session-Id"], max_age=300,
        )

    async def __call__(self, scope, receive, send):
        path = scope.get("path")
        if self.hosts and scope["type"] == "http" and path in ("/mcp", _AUTH_METADATA):
            headers = Headers(scope=scope)
            hosts = headers.getlist("host")
            if len(hosts) == 1 and hosts[0].lower() in self.hosts and headers.getlist("origin") == [_ORIGIN]:
                method = scope["method"]
                if path == _AUTH_METADATA and method == "GET" and self.oauth_metadata is not None:
                    response = PydanticJSONResponse(
                        self.oauth_metadata,
                        headers={"Cache-Control": "no-store", "Vary": "Origin", "Access-Control-Allow-Origin": _ORIGIN},
                    )
                    return await response(scope, receive, send)
                if path == "/mcp" and (
                    method in _METHODS or method == "OPTIONS" and len(headers.getlist("access-control-request-method")) == 1
                ):
                    return await self.cors(scope, receive, send)
        return await self.app(scope, receive, send)
