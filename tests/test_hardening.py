"""Tests for the hardening of an ``OAuthProxy``'s token state.

The flows run over HTTP against the provider's own routes, from the token
exchange on: the authorization code the upstream callback would store is
seeded into the provider's code store, as in ``test_store_restart``. The
upstream IdP's token endpoint is stood in for by a fake OAuth client that can
be held mid-refresh, which is what a slow IdP looks like to the ledger.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import time
from collections.abc import AsyncGenerator, AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import patch

import fastmcp
import httpx2
import pytest
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oauth_proxy.models import ClientCode
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from key_value.aio.stores.memory import MemoryStore
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette

from fastmcp_seaworthy import ClientAllowlist, OAuthHardening
from fastmcp_seaworthy import _limits as limits_module
from fastmcp_seaworthy.storage import OAuthStateSettings
from tests.test_store_restart import (
    SIGNING_KEY,
    open_storage,
    pod,
    start_provider,
)

BASE_URL = "https://mcp.example.com"
RESOURCE = f"{BASE_URL}/mcp"
REDIRECT_URI = "http://127.0.0.1:33418/callback"
CLIENT_ID = "dcr-client"
CODE_VERIFIER = "v" * 43
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


class FakeUpstream:
    """The upstream IdP's token endpoint: every refresh rotates its tokens.

    ``gate``, when set, holds each refresh until it is set, so a test can act
    while a refresh is in flight.
    """

    def __init__(self) -> None:
        self.refreshes = 0
        self.gate: asyncio.Event | None = None
        self.entered = asyncio.Event()

    def client(self) -> FakeUpstream:
        return self

    async def refresh_token(self, **_: Any) -> dict[str, Any]:
        self.refreshes += 1
        self.entered.set()
        if self.gate is not None:
            await self.gate.wait()
        return {
            "access_token": f"upstream-access-{self.refreshes}",
            "refresh_token": f"upstream-refresh-{self.refreshes}",
            "token_type": "Bearer",
            "expires_in": 3600,
        }

    async def aclose(self) -> None:
        return None


class Server:
    """One provider behind its routes, and the calls a client makes."""

    def __init__(self, provider: OAuthProxy, upstream: FakeUpstream):
        self.provider = provider
        self.upstream = upstream
        self.app = Starlette(routes=provider.get_routes("/mcp"))

    def http(self, source: str = "127.0.0.1") -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=self.app, client=(source, 50000)),
            base_url=BASE_URL,
        )

    async def register(self, client_id: str = CLIENT_ID) -> None:
        await self.provider.register_client(
            OAuthClientInformationFull(
                client_id=client_id,
                redirect_uris=[AnyUrl(REDIRECT_URI)],
                token_endpoint_auth_method="none",
            )
        )

    async def seed_code(self, code: str = "code", age: float = 0) -> str:
        """Store the code the upstream callback would, issued ``age`` seconds ago."""
        issued = time.time() - age
        await self.provider._code_store.put(
            key=code,
            value=ClientCode(
                code=code,
                client_id=CLIENT_ID,
                redirect_uri=REDIRECT_URI,
                code_challenge=_challenge(CODE_VERIFIER),
                code_challenge_method="S256",
                scopes=["openid"],
                idp_tokens={
                    "access_token": "upstream-access-0",
                    "refresh_token": "upstream-refresh-0",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
                expires_at=issued + 300,
                created_at=issued,
            ),
            ttl=300,
        )
        return code

    async def token(self, source: str = "127.0.0.1", **form: str) -> httpx2.Response:
        async with self.http(source) as client:
            return await client.post("/token", data={"client_id": CLIENT_ID, **form})

    async def sign_in(self) -> dict[str, Any]:
        await self.register()
        response = await self.token(
            grant_type="authorization_code",
            code=await self.seed_code(),
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
        )
        assert response.status_code == 200, response.text
        return response.json()

    async def refresh(self, refresh_token: str, **form: str) -> httpx2.Response:
        return await self.token(
            grant_type="refresh_token", refresh_token=refresh_token, **form
        )


@pytest.fixture(autouse=True)
def _fast_key_derivation() -> Iterator[None]:
    with patch.object(fastmcp.settings, "test_mode", True):
        yield


class Clock:
    """Moves ``time.time`` forward for everything: FastMCP, the ledger, JWTs."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch):
        self.offset = 0.0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


def memory_provider(**kwargs: Any) -> OAuthProxy:
    return OAuthProxy(
        upstream_authorization_endpoint="https://idp.example.com/authorize",
        upstream_token_endpoint="https://idp.example.com/token",
        upstream_client_id="upstream-client-id",
        upstream_client_secret="upstream-client-secret",
        token_verifier=StaticTokenVerifier(tokens={}),
        base_url=BASE_URL,
        client_storage=MemoryStore(),
        jwt_signing_key=SIGNING_KEY,
        **kwargs,
    )


@asynccontextmanager
async def serving(
    provider: OAuthProxy, hardening: OAuthHardening | None = None
) -> AsyncGenerator[Server]:
    upstream = FakeUpstream()
    (hardening or OAuthHardening()).apply(provider)
    with patch.object(
        provider, "_create_upstream_oauth_client", side_effect=upstream.client
    ):
        yield Server(provider, upstream)


@pytest.fixture
async def server() -> AsyncIterator[Server]:
    async with serving(memory_provider()) as server:
        yield server


# -- The ledger, on every store backend ---------------------------------------


@pytest.fixture(params=["file", "dynamodb", "postgres"])
def store_settings(request: pytest.FixtureRequest) -> OAuthStateSettings:
    """Settings for each store backend the library configures.

    The ``postgres`` case skips without a PostgreSQL server.
    """
    if request.param == "file":
        return OAuthStateSettings(jwt_signing_key=SIGNING_KEY)
    if request.param == "dynamodb":
        return OAuthStateSettings(
            jwt_signing_key=SIGNING_KEY,
            store_backend="dynamodb",
            store_dynamodb_table=request.getfixturevalue("dynamodb_table"),
        )
    return OAuthStateSettings(
        jwt_signing_key=SIGNING_KEY,
        store_backend="postgres",
        store_postgres_url=request.getfixturevalue("postgres_url"),
        store_postgres_table=request.getfixturevalue("postgres_table"),
        store_postgres_auto_create=True,
    )


@pytest.fixture
async def store_server(
    store_settings: OAuthStateSettings, tmp_path
) -> AsyncIterator[Server]:
    """A provider on ``store_settings``' backend, the way a pod builds it."""
    with pod(tmp_path):
        storage = None
        if store_settings.store_backend != "file":
            storage = await open_storage(store_settings)
        try:
            provider = start_provider(store_settings, client_storage=storage)
            async with serving(provider) as server:
                yield server
        finally:
            if storage is not None:
                await storage.close()


class TestRefreshLedger:
    async def test_refresh_rotates_the_pair(self, store_server: Server):
        first = await store_server.sign_in()
        response = await store_server.refresh(first["refresh_token"])
        assert response.status_code == 200
        second = response.json()
        assert second["refresh_token"] != first["refresh_token"]
        assert second["access_token"] != first["access_token"]

    async def test_a_lost_response_gets_the_same_pair_within_the_grace_period(
        self, store_server: Server, clock: Clock
    ):
        first = await store_server.sign_in()
        rotated = (await store_server.refresh(first["refresh_token"])).json()
        clock.advance(4)
        repeated = await store_server.refresh(first["refresh_token"])
        assert repeated.status_code == 200
        assert repeated.json()["access_token"] == rotated["access_token"]
        assert repeated.json()["refresh_token"] == rotated["refresh_token"]
        assert store_server.upstream.refreshes == 1
        # The pair it returned is the live one.
        assert (await store_server.refresh(rotated["refresh_token"])).status_code == 200

    async def test_reuse_after_the_grace_period_ends_the_grant(
        self, store_server: Server, clock: Clock, caplog: pytest.LogCaptureFixture
    ):
        first = await store_server.sign_in()
        rotated = (await store_server.refresh(first["refresh_token"])).json()
        clock.advance(6)
        with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.hardening"):
            reused = await store_server.refresh(first["refresh_token"])
        assert reused.status_code in (400, 401)
        assert reused.json()["error"] == "invalid_grant"
        assert "ended its grant" in caplog.text
        # Whoever holds the newer pair is out too.
        after = await store_server.refresh(rotated["refresh_token"])
        assert after.status_code in (400, 401)
        assert after.json()["error"] == "invalid_grant"

    async def test_a_parallel_refresh_gets_503(self, store_server: Server):
        first = await store_server.sign_in()
        store_server.upstream.gate = asyncio.Event()
        running = asyncio.create_task(store_server.refresh(first["refresh_token"]))
        await store_server.upstream.entered.wait()

        parallel = await store_server.refresh(first["refresh_token"])
        assert parallel.status_code == 503
        assert parallel.headers["Retry-After"] == "1"
        assert parallel.json()["error"] == "temporarily_unavailable"

        store_server.upstream.gate.set()
        rotated = await running
        assert rotated.status_code == 200
        # The retry the 503 asked for gets the pair the first one got.
        retried = await store_server.refresh(first["refresh_token"])
        assert retried.json()["refresh_token"] == rotated.json()["refresh_token"]
        assert store_server.upstream.refreshes == 1


class TestRefreshLedgerDetails:
    async def test_a_store_error_after_rotation_still_returns_the_pair(
        self, server: Server, caplog: pytest.LogCaptureFixture
    ):
        """FastMCP has rotated already, so the new pair is the client's only one."""
        first = await server.sign_in()
        store = server.provider._client_storage
        put = store.put

        async def failing_put(*args: Any, **kwargs: Any) -> None:
            if kwargs.get("collection") == "fastmcp-seaworthy-refresh-replay":
                raise RuntimeError("store hiccup")
            await put(*args, **kwargs)

        with (
            patch.object(store, "put", side_effect=failing_put),
            caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.hardening"),
        ):
            rotated = await server.refresh(first["refresh_token"])
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["refresh_token"] != first["refresh_token"]
        assert "Could not record a refresh" in caplog.text
        # Without the record there is no replay: a repeat is refused.
        repeated = await server.refresh(first["refresh_token"])
        assert repeated.status_code in (400, 401)
        # The rotated pair works.
        again = await server.refresh(rotated.json()["refresh_token"])
        assert again.status_code == 200, again.text

    async def test_the_replay_is_bound_to_the_client(self, server: Server):
        first = await server.sign_in()
        await server.refresh(first["refresh_token"])
        await server.register("another-client")
        stolen = await server.token(
            grant_type="refresh_token",
            refresh_token=first["refresh_token"],
            client_id="another-client",
        )
        assert stolen.status_code in (400, 401)

    async def test_no_replay_after_revocation(self, server: Server):
        first = await server.sign_in()
        rotated = (await server.refresh(first["refresh_token"])).json()
        async with server.http() as client:
            revoked = await client.post(
                "/revoke",
                data={"token": rotated["refresh_token"], "client_id": CLIENT_ID},
            )
        assert revoked.status_code == 200
        assert (await server.refresh(first["refresh_token"])).status_code in (400, 401)

    async def test_a_store_marker_from_another_replica_gets_503(self, server: Server):
        """The marker a refresh on another replica leaves in the shared store."""
        first = await server.sign_in()
        from fastmcp_seaworthy._limits import digest

        await server.provider._client_storage.put(
            key=digest(first["refresh_token"], 64),
            value={"since": time.time()},
            collection="fastmcp-seaworthy-refresh-in-flight",
            ttl=30,
        )
        assert (await server.refresh(first["refresh_token"])).status_code == 503
        assert server.upstream.refreshes == 0

    async def test_grace_zero_ends_the_grant_on_any_reuse(self, clock: Clock):
        async with serving(
            memory_provider(), OAuthHardening(refresh_grace_seconds=0)
        ) as server:
            first = await server.sign_in()
            rotated = (await server.refresh(first["refresh_token"])).json()
            clock.advance(1)
            assert (await server.refresh(first["refresh_token"])).status_code in (
                400,
                401,
            )
            assert (await server.refresh(rotated["refresh_token"])).status_code in (
                400,
                401,
            )

    async def test_revocation_racing_a_refresh_keeps_the_grant_ended(
        self, server: Server
    ):
        """Regression test for the refresh-revocation race FastMCP 4.2.7
        fixed: a refresh waiting on the IdP must not bring a grant back that
        was revoked meanwhile."""
        first = await server.sign_in()
        server.upstream.gate = asyncio.Event()
        running = asyncio.create_task(server.refresh(first["refresh_token"]))
        await server.upstream.entered.wait()
        async with server.http() as client:
            revoked = await client.post(
                "/revoke",
                data={"token": first["refresh_token"], "client_id": CLIENT_ID},
            )
        assert revoked.status_code == 200
        server.upstream.gate.set()
        response = await running
        assert response.status_code in (400, 401)
        assert response.json()["error"] == "invalid_grant"


# -- Lifetimes ----------------------------------------------------------------


class TestLifetimes:
    async def test_access_tokens_live_900_seconds_by_default(self, server: Server):
        """The upstream token lives 3600 s; the server's own one does not."""
        assert (await server.sign_in())["expires_in"] == 900
        assert server.provider._fastmcp_access_token_expiry_seconds == 900

    async def test_a_shorter_configured_lifetime_is_kept(self):
        async with serving(
            memory_provider(fastmcp_access_token_expiry_seconds=300)
        ) as server:
            assert (await server.sign_in())["expires_in"] == 300

    async def test_a_longer_configured_lifetime_is_capped(self):
        provider = memory_provider(fastmcp_access_token_expiry_seconds=86400)
        async with serving(provider, OAuthHardening(access_token_expiry_seconds=600)):
            assert provider._fastmcp_access_token_expiry_seconds == 600

    async def test_refreshed_access_tokens_have_the_same_lifetime(self, server: Server):
        first = await server.sign_in()
        assert (await server.refresh(first["refresh_token"])).json()[
            "expires_in"
        ] == 900

    @pytest.mark.parametrize(("age", "accepted"), [(59, True), (61, False)])
    async def test_authorization_codes_live_60_seconds(
        self, server: Server, age: float, accepted: bool
    ):
        await server.register()
        response = await server.token(
            grant_type="authorization_code",
            code=await server.seed_code(age=age),
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
        )
        if accepted:
            assert response.status_code == 200
        else:
            assert response.status_code in (400, 401)
            assert response.json()["error"] == "invalid_grant"

    async def test_a_loaded_code_reports_the_shorter_expiry(self, server: Server):
        await server.register()
        client = await server.provider.get_client(CLIENT_ID)
        assert client is not None
        code = await server.provider.load_authorization_code(
            client, await server.seed_code()
        )
        assert code is not None
        assert code.expires_at <= time.time() + 60


# -- Revocation ---------------------------------------------------------------


class TestRevocation:
    async def test_offered_and_advertised_for_public_clients(self, server: Server):
        assert server.provider._upstream_revocation_endpoint is None
        async with server.http() as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
        assert metadata["revocation_endpoint"] == f"{BASE_URL}/revoke"
        assert metadata["revocation_endpoint_auth_methods_supported"] == ["none"]

    async def test_revoking_ends_the_grant_without_the_upstream_idp(
        self, server: Server
    ):
        tokens = await server.sign_in()
        async with server.http() as client:
            revoked = await client.post(
                "/revoke",
                data={"token": tokens["refresh_token"], "client_id": CLIENT_ID},
            )
        assert revoked.status_code == 200
        response = await server.refresh(tokens["refresh_token"])
        assert response.status_code in (400, 401)
        assert response.json()["error"] == "invalid_grant"
        assert server.upstream.refreshes == 0

    async def test_a_revoked_access_token_stops_validating(self, server: Server):
        tokens = await server.sign_in()
        async with server.http() as client:
            await client.post(
                "/revoke",
                data={"token": tokens["access_token"], "client_id": CLIENT_ID},
            )
        assert await server.provider.load_access_token(tokens["access_token"]) is None


# -- Token request checks -----------------------------------------------------


class TestTokenRequestChecks:
    @pytest.mark.parametrize(
        "resource",
        ["https://other.example.com/mcp", f"{BASE_URL}/other", "not a url"],
    )
    async def test_another_resource_is_refused_at_refresh(
        self, server: Server, resource: str
    ):
        tokens = await server.sign_in()
        response = await server.refresh(tokens["refresh_token"], resource=resource)
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"
        assert server.upstream.refreshes == 0

    @pytest.mark.parametrize(
        "resource", [RESOURCE, f"{RESOURCE}/", "HTTPS://MCP.example.com/mcp"]
    )
    async def test_the_servers_resource_is_accepted(
        self, server: Server, resource: str
    ):
        tokens = await server.sign_in()
        response = await server.refresh(tokens["refresh_token"], resource=resource)
        assert response.status_code == 200

    async def test_another_resource_is_refused_at_code_exchange(self, server: Server):
        await server.register()
        response = await server.token(
            grant_type="authorization_code",
            code=await server.seed_code(),
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
            resource="https://other.example.com/mcp",
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_target"

    @pytest.mark.parametrize("verifier", ["v" * 42, "v" * 129, "v" * 42 + "!"])
    async def test_a_code_verifier_of_an_impossible_shape_is_refused(
        self, server: Server, verifier: str
    ):
        await server.register()
        response = await server.token(
            grant_type="authorization_code",
            code=await server.seed_code(),
            redirect_uri=REDIRECT_URI,
            code_verifier=verifier,
        )
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"
        assert "43 to 128" in response.json()["error_description"]

    async def test_a_128_character_verifier_passes_the_check(self, server: Server):
        await server.register()
        response = await server.token(
            grant_type="authorization_code",
            code=await server.seed_code(),
            redirect_uri=REDIRECT_URI,
            code_verifier="v" * 128,
        )
        # Past the shape check; only the challenge does not match.
        assert response.json()["error"] == "invalid_grant"


# -- Request limits -----------------------------------------------------------


class TestRequestLimits:
    async def test_a_large_body_gets_413(self):
        async with serving(
            memory_provider(), OAuthHardening(max_request_body_bytes=100)
        ) as server:
            response = await server.token(grant_type="refresh_token", padding="x" * 200)
            register = await server.http().post(
                "/register", json={"redirect_uris": [REDIRECT_URI], "x": "y" * 200}
            )
        assert response.status_code == 413
        assert register.status_code == 413

    async def test_token_requests_are_rate_limited_per_address(self):
        async with serving(
            memory_provider(), OAuthHardening(max_token_requests_per_ip=2)
        ) as server:
            for _ in range(2):
                response = await server.token(
                    grant_type="refresh_token", source="192.0.2.1"
                )
                assert response.status_code in (400, 401)
            limited = await server.token(grant_type="refresh_token", source="192.0.2.1")
            other = await server.token(grant_type="refresh_token", source="192.0.2.2")
        assert limited.status_code == 429
        assert limited.json()["error"] == "temporarily_unavailable"
        assert int(limited.headers["Retry-After"]) <= 60
        assert other.status_code in (400, 401)

    async def authorize(
        self, server: Server, source: str, client_id: str = CLIENT_ID
    ) -> httpx2.Response:
        async with server.http(source) as client:
            return await client.get(
                "/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": REDIRECT_URI,
                    "response_type": "code",
                    "code_challenge": _challenge(CODE_VERIFIER),
                    "code_challenge_method": "S256",
                    "state": "state",
                },
            )

    async def test_pending_authorizations_are_limited_per_client_and_address(self):
        async with serving(
            memory_provider(), OAuthHardening(max_pending_authorizations=2)
        ) as server:
            await server.register()
            await server.register("another-client")
            for _ in range(2):
                assert (await self.authorize(server, "192.0.2.1")).status_code < 400
            limited = await self.authorize(server, "192.0.2.1")
            other_address = await self.authorize(server, "192.0.2.2")
            other_client = await self.authorize(server, "192.0.2.1", "another-client")
        assert limited.status_code == 429
        assert other_address.status_code < 400
        assert other_client.status_code < 400

    async def test_an_ipv6_slash_64_shares_the_token_limit(self):
        async with serving(
            memory_provider(), OAuthHardening(max_token_requests_per_ip=1)
        ) as server:
            first = await server.token(grant_type="refresh_token", source="2001:db8::1")
            limited = await server.token(
                grant_type="refresh_token", source="2001:db8::ffff:2"
            )
            other = await server.token(
                grant_type="refresh_token", source="2001:db8:0:1::1"
            )
        assert first.status_code in (400, 401)
        assert limited.status_code == 429
        assert other.status_code in (400, 401)

    async def test_an_ipv6_slash_64_shares_the_authorization_limit(self):
        async with serving(
            memory_provider(), OAuthHardening(max_pending_authorizations=1)
        ) as server:
            await server.register()
            assert (await self.authorize(server, "2001:db8::1")).status_code < 400
            limited = await self.authorize(server, "2001:db8::ffff:2")
            other = await self.authorize(server, "2001:db8:0:1::1")
        assert limited.status_code == 429
        assert other.status_code < 400

    async def test_a_posted_authorization_counts_under_its_client(self):
        async def post(server: Server, client_id: str) -> httpx2.Response:
            async with server.http("192.0.2.1") as client:
                return await client.post(
                    "/authorize",
                    data={
                        "client_id": client_id,
                        "redirect_uri": REDIRECT_URI,
                        "response_type": "code",
                        "code_challenge": _challenge(CODE_VERIFIER),
                        "code_challenge_method": "S256",
                        "state": "state",
                    },
                )

        async with serving(
            memory_provider(), OAuthHardening(max_pending_authorizations=1)
        ) as server:
            await server.register()
            await server.register("another-client")
            assert (await post(server, CLIENT_ID)).status_code < 400
            limited = await post(server, CLIENT_ID)
            other_client = await post(server, "another-client")
        assert limited.status_code == 429
        assert other_client.status_code < 400

    async def test_a_refused_private_address_points_at_the_proxy(
        self, caplog: pytest.LogCaptureFixture
    ):
        async with serving(
            memory_provider(), OAuthHardening(max_token_requests_per_ip=1)
        ) as server:
            await server.token(grant_type="refresh_token", source="10.0.0.1")
            with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.hardening"):
                limited = await server.token(
                    grant_type="refresh_token", source="10.0.0.1"
                )
        assert limited.status_code == 429
        assert "FORWARDED_ALLOW_IPS" in caplog.text

    @pytest.mark.parametrize(
        ("source", "hinted"),
        [("10.0.0.1", True), ("127.0.0.1", True), ("1.1.1.1", False), ("x", False)],
    )
    def test_proxy_hint(self, source: str, hinted: bool):
        scope = {"type": "http", "client": (source, 50000)}
        assert bool(limits_module.proxy_hint(scope)) is hinted

    async def test_refusals_carry_the_cors_headers(self):
        """A browser-based client must be able to read the guards' refusals."""
        origin = {"Origin": "https://inspector.example.com"}
        async with (
            serving(
                memory_provider(),
                OAuthHardening(max_request_body_bytes=200, max_token_requests_per_ip=1),
            ) as server,
            server.http() as client,
        ):
            bad_verifier = await client.post(
                "/token",
                data={
                    "client_id": CLIENT_ID,
                    "grant_type": "authorization_code",
                    "code": "code",
                    "code_verifier": "short",
                },
                headers=origin,
            )
            too_large = await client.post(
                "/token", data={"padding": "x" * 300}, headers=origin
            )
            limited = await client.post(
                "/token", data={"grant_type": "refresh_token"}, headers=origin
            )
        assert bad_verifier.status_code == 400
        assert too_large.status_code == 413
        assert limited.status_code == 429
        for response in (bad_verifier, too_large, limited):
            assert response.headers["Access-Control-Allow-Origin"] == "*"

    async def test_refused_authorizations_do_not_count(self):
        async with serving(
            memory_provider(), OAuthHardening(max_pending_authorizations=1)
        ) as server:
            await server.register()
            assert (
                await self.authorize(server, "192.0.2.1", "unknown")
            ).status_code >= 400
            assert (await self.authorize(server, "192.0.2.1")).status_code < 400


# -- Settings and apply -------------------------------------------------------


class TestSettings:
    def test_defaults(self):
        hardening = OAuthHardening()
        assert hardening.access_token_expiry_seconds == 900
        assert hardening.authorization_code_expiry_seconds == 60
        assert hardening.refresh_grace_seconds == 5
        assert hardening.max_request_body_bytes == 65536
        assert hardening.max_pending_authorizations == 10
        assert hardening.max_token_requests_per_ip == 60
        assert hardening.rate_limit_window_seconds == 60

    def test_from_env(self):
        assert OAuthHardening.from_env(
            {
                "OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS": "300",
                "OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS": " 30 ",
                "OAUTH_REFRESH_GRACE_SECONDS": "0",
                "OAUTH_MAX_REQUEST_BODY_BYTES": "0",
                "OAUTH_MAX_PENDING_AUTHORIZATIONS": "3",
                "OAUTH_MAX_TOKEN_REQUESTS_PER_IP": "20",
                "OAUTH_RATE_LIMIT_WINDOW_SECONDS": "10",
                "OAUTH_UNRELATED": "x",
            }
        ) == OAuthHardening(300, 30, 0, 0, 3, 20, 10)

    def test_unset_and_empty_are_the_defaults(self):
        assert OAuthHardening.from_env({}) == OAuthHardening()
        assert (
            OAuthHardening.from_env({"OAUTH_REFRESH_GRACE_SECONDS": ""})
            == OAuthHardening()
        )

    @pytest.mark.parametrize(
        ("name", "raw", "rule"),
        [
            ("OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS", "901", "between 1 and 900"),
            ("OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS", "0", "between 1 and 900"),
            ("OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS", "61", "between 1 and 60"),
            ("OAUTH_REFRESH_GRACE_SECONDS", "61", "between 0 and 60"),
            ("OAUTH_MAX_REQUEST_BODY_BYTES", "-1", "0 or more"),
            ("OAUTH_RATE_LIMIT_WINDOW_SECONDS", "0", "1 or more"),
            ("OAUTH_MAX_TOKEN_REQUESTS_PER_IP", "many", "a whole number"),
        ],
    )
    def test_out_of_range_is_refused_naming_the_setting(self, name, raw, rule):
        with pytest.raises(ValueError, match=f"{name} must be {rule}"):
            OAuthHardening.from_env({name: raw})

    def test_describe(self):
        description = OAuthHardening().describe()
        assert "access tokens live 900s" in description
        assert "refresh grace 5s" in description
        assert "revocation offered" in description

    def test_refuses_a_provider_that_is_not_an_oauth_proxy(self):
        with pytest.raises(TypeError, match="needs an OAuthProxy"):
            OAuthHardening().apply(
                InMemoryOAuthProvider(base_url=BASE_URL)  # ty: ignore[invalid-argument-type]
            )

    def test_refuses_to_apply_twice(self):
        provider = OAuthHardening().apply(memory_provider())
        with pytest.raises(ValueError, match="already applied"):
            OAuthHardening().apply(provider)

    @pytest.mark.parametrize("hardening_first", [True, False])
    async def test_combines_with_the_client_allowlist_in_either_order(
        self, hardening_first: bool
    ):
        from fastmcp_seaworthy import DynamicClientRegistration

        provider = memory_provider()
        allowlist = ClientAllowlist(
            registration=DynamicClientRegistration(max_registrations_per_ip=1)
        )
        if hardening_first:
            allowlist.apply(OAuthHardening().apply(provider))
        else:
            OAuthHardening().apply(allowlist.apply(provider))
        server = Server(provider, FakeUpstream())
        async with server.http() as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
            body = {"redirect_uris": [REDIRECT_URI]}
            first = await client.post("/register", json=body)
            second = await client.post("/register", json=body)
        assert metadata["revocation_endpoint_auth_methods_supported"] == ["none"]
        assert first.status_code == 201
        assert second.status_code == 429
