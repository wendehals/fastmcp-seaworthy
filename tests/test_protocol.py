"""MCP revision 2026-07-28 through the OAuth layer this package builds.

The 2026-07-28 revision replaces the ``initialize`` handshake with stateless
requests and ``server/discover``. Everything this package puts in front of a
server -- the host router, the per-hostname ``OAuthProxy``, the client
allowlist and the OAuth hardening -- sits in the path of those requests, so a
change in FastMCP or the MCP SDK that makes one of them refuse or mangle a
modern request must fail here.
"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator, Iterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import patch

import fastmcp
import httpx2
import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.transports.http import StreamableHttpTransport
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from key_value.aio.stores.memory import MemoryStore
from mcp_types.version import LATEST_MODERN_VERSION

from fastmcp_seaworthy import (
    ClientAllowlist,
    HostRouter,
    OAuthHardening,
    build_host_router,
)
from tests.test_host_router_integration import running
from tests.test_store_restart import UPSTREAM_ACCESS_TOKEN, client, sign_in

MODERN = "2026-07-28"
PRIMARY = "https://mcp.example.io"
ALIAS = "https://mcp.example.com"
SIGNING_KEY = "protocol-test-signing-key-0123456789abcdef"


@pytest.fixture(autouse=True)
def _fast_key_derivation() -> Iterator[None]:
    with patch.object(fastmcp.settings, "test_mode", True):
        yield


class Deployment:
    """One server behind both hostnames, each with a hardened OAuth proxy."""

    def __init__(self) -> None:
        self.server = FastMCP(name="protocol-test-server")

        @self.server.tool
        def echo(text: str) -> str:
            return text

        # One store for every hostname, as serve_http opens it: a token issued
        # on one hostname is then found in the store on the other, and only the
        # per-hostname binding of the token can refuse it there.
        self.store = MemoryStore()
        self.providers: dict[str, OAuthProxy] = {}
        self.router: HostRouter = build_host_router(
            self.server, [PRIMARY, ALIAS], self._auth_for
        )

    def _auth_for(self, base_url: str) -> OAuthProxy:
        provider = OAuthProxy(
            upstream_authorization_endpoint="https://idp.example.com/authorize",
            upstream_token_endpoint="https://idp.example.com/token",
            upstream_client_id="upstream-client-id",
            upstream_client_secret="upstream-client-secret",
            # Stands in for the IdP: the upstream token the sign-in stores.
            token_verifier=StaticTokenVerifier(
                tokens={
                    UPSTREAM_ACCESS_TOKEN: {
                        "client_id": "upstream-client-id",
                        "scopes": ["openid"],
                    }
                }
            ),
            base_url=base_url,
            client_storage=self.store,
            jwt_signing_key=SIGNING_KEY,
        )
        OAuthHardening().apply(ClientAllowlist().apply(provider))
        self.providers[base_url] = provider
        return provider

    async def access_token(self, base_url: str) -> str:
        provider = self.providers[base_url]
        info = client(f"client-of-{base_url}")
        await provider.register_client(info)
        return await sign_in(provider, info)  # ty: ignore[invalid-argument-type]

    def client(self, base_url: str, token: str | None, mode: str = "auto") -> Client:
        def http_client(
            headers: dict[str, str] | None = None,
            timeout: httpx2.Timeout | None = None,
            auth: httpx2.Auth | None = None,
            **kwargs: Any,  # FastMCP passes more, such as follow_redirects
        ) -> httpx2.AsyncClient:
            return httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=self.router),
                headers=headers,
                timeout=timeout,
                auth=auth,
                **kwargs,
            )

        transport = StreamableHttpTransport(
            f"{base_url}/mcp", auth=token, httpx_client_factory=http_client
        )
        return Client(transport, mode=mode)


@asynccontextmanager
async def deployed() -> AsyncGenerator[Deployment]:
    """A context manager rather than a fixture: the lifespans hold anyio cancel
    scopes, which must be left in the task that entered them."""
    deployment = Deployment()
    # As serve_http does: the server lifespan held around the router's.
    async with deployment.server._lifespan_manager(), running(deployment.router):
        yield deployment


def test_the_sdk_knows_the_revision():
    """If the SDK's newest revision moves on, add it here rather than lose it."""
    assert LATEST_MODERN_VERSION == MODERN


@pytest.mark.parametrize("base_url", [PRIMARY, ALIAS])
async def test_a_modern_client_discovers_the_server_and_calls_a_tool(base_url: str):
    async with deployed() as deployment:
        token = await deployment.access_token(base_url)
        # "auto" probes server/discover first and falls back to initialize on
        # any error, so the negotiated revision shows that server/discover got
        # through.
        async with deployment.client(base_url, token) as mcp:
            assert mcp.protocol_version == MODERN
            assert mcp.initialize_result is None
            assert mcp.server_info is not None
            assert mcp.server_info.name == "protocol-test-server"
            result = await mcp.call_tool("echo", {"text": "hello"})
    assert result.data == "hello"


async def test_a_client_pinned_to_the_revision_calls_a_tool():
    async with deployed() as deployment:
        token = await deployment.access_token(PRIMARY)
        async with deployment.client(PRIMARY, token, mode=MODERN) as mcp:
            assert mcp.protocol_version == MODERN
            tools = await mcp.list_tools()
            result = await mcp.call_tool("echo", {"text": "pinned"})
    assert [tool.name for tool in tools] == ["echo"]
    assert result.data == "pinned"


async def discover(
    deployment: Deployment, base_url: str, token: str | None = None
) -> httpx2.Response:
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MODERN,
        "Mcp-Method": "server/discover",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=deployment.router), base_url=base_url
    ) as http:
        return await http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            },
        )


def result_of(response: httpx2.Response) -> dict[str, Any]:
    """The JSON-RPC result of a response, as JSON or as an SSE ``data:`` line.

    Fails on a JSON-RPC error, which arrives with status 200 too.
    """
    if response.headers["content-type"].startswith("text/event-stream"):
        lines = [
            line.removeprefix("data:").strip()
            for line in response.text.splitlines()
            if line.startswith("data:")
        ]
        assert len(lines) == 1, response.text
        message = json.loads(lines[0])
    else:
        message = response.json()
    assert "error" not in message, message
    return message["result"]


@pytest.mark.parametrize("base_url", [PRIMARY, ALIAS])
async def test_discover_without_a_token_gets_the_challenge_of_its_hostname(
    base_url: str,
):
    async with deployed() as deployment:
        response = await discover(deployment, base_url)
    assert response.status_code == 401
    challenge = response.headers["WWW-Authenticate"]
    assert f'resource_metadata="{base_url}/.well-known/oauth-protected-resource' in (
        challenge
    )


async def test_a_token_of_one_hostname_is_refused_on_the_other():
    """Each hostname is its own OAuth resource, in the modern revision too."""
    async with deployed() as deployment:
        token = await deployment.access_token(PRIMARY)
        accepted = await discover(deployment, PRIMARY, token)
        refused = await discover(deployment, ALIAS, token)
    assert accepted.status_code == 200, accepted.text
    assert MODERN in result_of(accepted)["supportedVersions"]
    assert refused.status_code == 401
