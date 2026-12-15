"""End-to-end check that two hostnames really do advertise two identities.

The unit tests verify the wiring with mocks. This one exercises the actual
FastMCP stack: two live ASGI apps built over one server, routed by ``Host``, and
asked for their OAuth 2.0 protected-resource metadata. If FastMCP's ``base_url``
were request-derived, or if the router leaked one app's identity into the other,
these documents would come back identical -- which is exactly the failure the
whole design exists to prevent.
"""

import asyncio
import json
from contextlib import asynccontextmanager

import httpx2
import pytest
from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from fastmcp.server.http import create_streamable_http_app

from fastmcp_seaworthy.host_router import HostRouter
from fastmcp_seaworthy.serve import build_host_router

PRIMARY = "https://mcp.example.io"
ALIAS = "https://mcp.example.com"

PRM_PATH = "/.well-known/oauth-protected-resource/mcp"


def _auth(base_url: str) -> InMemoryOAuthProvider:
    """A real ``OAuthProvider`` that reaches no IdP at construction.

    The identity plumbing under test -- protected-resource metadata,
    authorization-server metadata, the challenge on a protected route -- lives
    in the ``OAuthProvider`` base class, so this exercises the same code path as
    the IdP-backed providers a production deployment uses, without a live IdP.
    """
    return InMemoryOAuthProvider(base_url=base_url)


@pytest.fixture
def router():
    server = FastMCP(name="test-server")

    @server.tool()
    def ping() -> str:
        return "pong"

    apps = {
        base_url: create_streamable_http_app(
            server=server,
            streamable_http_path="/mcp",
            auth=_auth(base_url),
        )
        for base_url in (PRIMARY, ALIAS)
    }
    return HostRouter(apps, canonical_base_url=PRIMARY)


async def _get(router, path, host=None):
    headers = {"Host": host} if host else {}
    transport = httpx2.ASGITransport(app=router)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        return await client.get(path, headers=headers)


@pytest.mark.asyncio
async def test_each_host_advertises_itself_as_the_resource(router):
    """The decisive property: a client that reached the alias hostname is never
    handed the primary hostname to continue its OAuth flow with."""
    primary = (await _get(router, PRM_PATH, "mcp.example.io")).json()
    alias = (await _get(router, PRM_PATH, "mcp.example.com")).json()

    assert primary["resource"] == f"{PRIMARY}/mcp"
    assert primary["authorization_servers"] == [f"{PRIMARY}/"]

    assert alias["resource"] == f"{ALIAS}/mcp"
    assert alias["authorization_servers"] == [f"{ALIAS}/"]

    # Nothing from the primary identity bleeds into the alias document.
    assert "example.io" not in str(alias)


@pytest.mark.asyncio
async def test_authorization_server_metadata_is_per_host(router):
    """Discovery continues on whichever host the client arrived at, so the
    authorize/token endpoints must be on that host too -- otherwise a client
    blocked from the primary domain still cannot complete the flow."""
    primary = (
        await _get(router, "/.well-known/oauth-authorization-server", "mcp.example.io")
    ).json()
    alias = (
        await _get(router, "/.well-known/oauth-authorization-server", "mcp.example.com")
    ).json()

    assert primary["issuer"].rstrip("/") == PRIMARY
    assert primary["authorization_endpoint"].startswith(PRIMARY)
    assert primary["token_endpoint"].startswith(PRIMARY)

    assert alias["issuer"].rstrip("/") == ALIAS
    assert alias["authorization_endpoint"].startswith(ALIAS)
    assert alias["token_endpoint"].startswith(ALIAS)


@pytest.mark.asyncio
async def test_unknown_host_gets_the_canonical_identity(router):
    """Health probes address the pod IP. They must reach a working app, and the
    one they reach is the canonical identity rather than an arbitrary one."""
    body = (await _get(router, PRM_PATH, "10.0.1.7")).json()
    assert body["resource"] == f"{PRIMARY}/mcp"


@pytest.mark.asyncio
async def test_protected_endpoint_challenges_with_its_own_metadata_url(router):
    """The 401 is what bootstraps discovery: it points the client at the
    resource metadata of the host it actually contacted."""
    transport = httpx2.ASGITransport(app=router)
    async with httpx2.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        response = await client.post(
            "/mcp",
            headers={"Host": "mcp.example.com", "Accept": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )

    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert f"{ALIAS}{PRM_PATH}" in challenge
    assert "example.io" not in challenge


# ---------------------------------------------------------------------------
# Lifespan reaches the session manager
# ---------------------------------------------------------------------------


@asynccontextmanager
async def running(app):
    """Drive the ASGI lifespan protocol for real, in a background task.

    ``httpx2.ASGITransport`` never sends lifespan events, so the tests above
    exercise routing and metadata only — they would still pass if the router
    started no child at all. A request that gets past auth needs the child's
    StreamableHTTPSessionManager, which exists only if its lifespan ran.
    """
    inbox: asyncio.Queue = asyncio.Queue()
    started, finished = asyncio.Event(), asyncio.Event()

    async def send(message):
        if message["type"] == "lifespan.startup.complete":
            started.set()
        elif message["type"] == "lifespan.shutdown.complete":
            finished.set()
        elif message["type"].endswith(".failed"):
            raise AssertionError(f"lifespan failed: {message}")

    task = asyncio.create_task(app({"type": "lifespan"}, inbox.get, send))
    await inbox.put({"type": "lifespan.startup"})
    await asyncio.wait_for(started.wait(), timeout=10)
    try:
        yield
    finally:
        await inbox.put({"type": "lifespan.shutdown"})
        await asyncio.wait_for(finished.wait(), timeout=10)
        await task


@pytest.mark.asyncio
async def test_every_host_serves_a_live_mcp_session_over_one_server_lifespan():
    """Each child app must have its own started session manager, on every
    hostname -- not just the canonical one whose lifespan might have run by
    accident -- while the server behind them runs its lifespan exactly once.

    The nesting mirrors ``serve_http``: the server's private, reference-counted
    ``_lifespan_manager`` is held open around the router, and every child's
    session manager enters it again on startup. That private API is the one
    thing this package borrows from fastmcp without a compatibility promise, so
    this test is where its loss must surface: an ``AttributeError`` if the
    method disappears, and a lifespan entered once per hostname -- or torn
    down when the router stops, while the server is still being served -- if
    it stops counting.
    """
    lifespan_events: list[str] = []

    @asynccontextmanager
    async def counted_lifespan(_server):
        lifespan_events.append("enter")
        try:
            yield {}
        finally:
            lifespan_events.append("exit")

    server = FastMCP(name="test-server", lifespan=counted_lifespan)

    @server.tool()
    def ping() -> str:
        return "pong"

    # No auth here: this test is about the transport being live, and the 401
    # test above already covers the auth boundary.
    apps = {
        base_url: create_streamable_http_app(server=server, streamable_http_path="/mcp")
        for base_url in (PRIMARY, ALIAS)
    }
    router = HostRouter(apps, canonical_base_url=PRIMARY)

    async with server._lifespan_manager():
        async with running(router):
            await _initialize_on_every_host(router)
            assert lifespan_events == ["enter"], "server lifespan ran per hostname"
        assert lifespan_events == ["enter"], "router shutdown ended the lifespan"
    assert lifespan_events == ["enter", "exit"]


async def _initialize_on_every_host(router):
    """Open an MCP session on each hostname, failing on the first that cannot."""
    for host in ("mcp.example.io", "mcp.example.com"):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=router),
            base_url="http://testserver",
        ) as client:
            response = await client.post(
                "/mcp",
                headers={
                    "Host": host,
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"},
                    },
                },
            )

        assert response.status_code == 200, (host, response.text)
        assert response.headers.get("mcp-session-id"), host


# ---------------------------------------------------------------------------
# Request body limit
# ---------------------------------------------------------------------------


async def _post_mcp(app, host: str, body: bytes):
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        return await client.post(
            "/mcp",
            headers={
                "Host": host,
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            content=body,
        )


def _initialize_body(padding: int = 0) -> bytes:
    """An ``initialize`` request, padded to carry at least ``padding`` bytes."""
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test" + "x" * padding, "version": "1"},
            },
        }
    ).encode()


@pytest.mark.asyncio
async def test_the_body_limit_applies_on_every_hostname():
    server = FastMCP(name="test-server")
    router = build_host_router(
        server, [PRIMARY, ALIAS], lambda _: None, max_request_body_size=1024
    )
    small, large = _initialize_body(), _initialize_body(padding=2048)
    assert len(small) <= 512
    assert len(large) > 2048

    async with server._lifespan_manager(), running(router):
        for host in ("mcp.example.io", "mcp.example.com"):
            assert (await _post_mcp(router, host, large)).status_code == 413, host
            served = await _post_mcp(router, host, small)
            assert served.status_code == 200, (host, served.text)


# ---------------------------------------------------------------------------
# Trusted proxies
# ---------------------------------------------------------------------------

ASGI_PEER = "127.0.0.1"
"""The peer ``httpx2.ASGITransport`` reports for every request."""


def _behind_a_proxy(trusted_proxies):
    """Two identities with FastMCP's guard admitting their hostnames only."""
    return build_host_router(
        FastMCP(name="test-server"),
        [PRIMARY, ALIAS],
        _auth,
        host_origin_protection=True,
        allowed_hosts=["mcp.example.io", "mcp.example.com"],
        trusted_proxies=trusted_proxies,
    )


async def _get_forwarded(router, host: str, forwarded_host: str):
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=router), base_url="http://testserver"
    ) as client:
        return await client.get(
            PRM_PATH, headers={"Host": host, "X-Forwarded-Host": forwarded_host}
        )


@pytest.mark.asyncio
async def test_a_trusted_proxys_forwarded_host_reaches_its_identity_and_the_guard():
    """The ingress forwards to the pod IP: without the forwarded host the
    guard would refuse the request, and the router would pick the canonical
    identity for it."""
    router = _behind_a_proxy([ASGI_PEER])

    response = await _get_forwarded(router, "10.0.0.7:8080", "mcp.example.com")

    assert response.status_code == 200, response.text
    assert response.json()["resource"] == f"{ALIAS}/mcp"


@pytest.mark.asyncio
async def test_an_untrusted_peer_cannot_pick_an_identity_with_a_header():
    router = _behind_a_proxy(["192.0.2.1"])

    # Its own Host decides: the canonical identity, whatever it claims.
    chosen = await _get_forwarded(router, "mcp.example.io", "mcp.example.com")
    assert chosen.json()["resource"] == f"{PRIMARY}/mcp"
    # And the guard judges that Host, not the forwarded one.
    refused = await _get_forwarded(router, "10.0.0.7:8080", "mcp.example.com")
    assert refused.status_code == 421


@pytest.mark.asyncio
async def test_the_guard_judges_the_forwarded_host():
    """A trusted proxy forwarding a hostname nobody configured gets the
    guard's refusal, not the canonical identity."""
    router = _behind_a_proxy([ASGI_PEER])

    response = await _get_forwarded(router, "mcp.example.io", "other.example.net")

    assert response.status_code == 421


# ---------------------------------------------------------------------------
# Strict hosts
# ---------------------------------------------------------------------------


def _strict(**kwargs):
    return build_host_router(
        FastMCP(name="test-server"), [PRIMARY, ALIAS], _auth, **kwargs
    )


@pytest.mark.asyncio
async def test_strict_hosts_serve_only_the_configured_hostnames():
    router = _strict(strict_hosts=True)

    for host, base_url in (("mcp.example.io", PRIMARY), ("mcp.example.com:443", ALIAS)):
        assert (await _get(router, PRM_PATH, host)).json()["resource"] == (
            f"{base_url}/mcp"
        )
    for host in (
        "other.example.net",
        "localhost:8000",
        "127.0.0.1",
        "[::1]",
        "10.0.1.7",
    ):
        refused = await _get(router, PRM_PATH, host)
        assert refused.status_code == 421, host
        assert refused.text == "Misdirected Request"


@pytest.mark.asyncio
async def test_strict_hosts_close_what_the_guard_leaves_open():
    """FastMCP's guard admits the loopback names whatever allowed_hosts say,
    which reaches the canonical identity; the strict router refuses first."""
    guarded = {
        "host_origin_protection": True,
        "allowed_hosts": ["mcp.example.io", "mcp.example.com"],
    }

    admitted = await _get(_strict(**guarded), PRM_PATH, "localhost")
    assert admitted.status_code == 200
    assert admitted.json()["resource"] == f"{PRIMARY}/mcp"

    refused = await _get(_strict(strict_hosts=True, **guarded), PRM_PATH, "localhost")
    assert refused.status_code == 421


@pytest.mark.asyncio
async def test_strict_hosts_serve_the_forwarded_host_of_a_trusted_proxy():
    router = _strict(strict_hosts=True, trusted_proxies=[ASGI_PEER])

    served = await _get_forwarded(router, "10.0.0.7:8080", "mcp.example.com")
    assert served.json()["resource"] == f"{ALIAS}/mcp"
    refused = await _get_forwarded(router, "mcp.example.com", "other.example.net")
    assert refused.status_code == 421
