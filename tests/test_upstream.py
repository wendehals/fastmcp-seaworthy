"""The upstream IdP presets against recorded discovery documents and minted tokens.

Each preset reads its IdP's OpenID Connect discovery document, recorded under
``tests/fixtures/discovery`` with placeholder IDs, through FastMCP's own fetch.
The IdP's key set is served from memory, so a test can rotate its keys or take
it down, and the access tokens are signed with those keys the way the IdP signs
them: Cognito with a ``client_id`` claim and no ``aud``, Keycloak with an
``aud``, Entra ID with its identifier URI as ``aud`` and an ``scp`` claim.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncGenerator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastmcp import FastMCP
from fastmcp.server.auth import TokenVerificationError
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oidc_proxy import _clear_oidc_configuration_cache
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from joserfc.jwk import RSAKey
from key_value.aio.stores.memory import MemoryStore
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from fastmcp_seaworthy.upstream import (
    RETRY_AFTER_SECONDS,
    CognitoJWTVerifier,
    CognitoPreset,
    EntraPreset,
    KeycloakPreset,
    UpstreamJWTVerifier,
    UpstreamSettings,
    VerificationUnavailableMiddleware,
)
from tests.test_host_router_integration import running
from tests.test_store_restart import client, sign_in

DISCOVERY = Path(__file__).resolve().parent / "fixtures" / "discovery"
BASE_URL = "https://mcp.example.com"
SIGNING_KEY = "upstream-test-signing-key-0123456789abcdef"
REDIRECT_CLIENT_ID = "client-of-the-upstream-tests"

COGNITO_ISSUER = "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_XXXXXXXXX"
KEYCLOAK_ISSUER = "https://keycloak.example.com/realms/acme"
ENTRA_TENANT = "00000000-0000-0000-0000-000000000000"
ENTRA_ISSUER = f"https://login.microsoftonline.com/{ENTRA_TENANT}/v2.0"


@dataclass
class Idp:
    """One IdP: the environment that selects it and the tokens it issues."""

    name: str
    environment: dict[str, str]
    preset: type[OAuthProxy]
    verifier: type[JWTVerifier]
    claims: dict[str, Any]
    """What sets a token apart as issued to this app: audience, client, scopes."""
    foreign_claims: dict[str, Any]
    """The same, for a token the IdP issued to another app."""

    @property
    def discovery(self) -> dict[str, Any]:
        return json.loads((DISCOVERY / f"{self.name}.json").read_text("utf-8"))


IDPS = [
    Idp(
        name="cognito",
        environment={
            "UPSTREAM_PROVIDER": "cognito",
            "UPSTREAM_ISSUER_URL": COGNITO_ISSUER,
            "UPSTREAM_CLIENT_ID": "cognito-client-id",
            "UPSTREAM_CLIENT_SECRET": "cognito-client-secret",
        },
        preset=CognitoPreset,
        verifier=CognitoJWTVerifier,
        claims={
            "client_id": "cognito-client-id",
            "token_use": "access",
            "scope": "openid email",
        },
        foreign_claims={
            "client_id": "another-cognito-client",
            "token_use": "access",
            "scope": "openid email",
        },
    ),
    Idp(
        name="keycloak",
        environment={
            "UPSTREAM_PROVIDER": "keycloak",
            "UPSTREAM_ISSUER_URL": KEYCLOAK_ISSUER,
            "UPSTREAM_CLIENT_ID": "keycloak-client-id",
            "UPSTREAM_CLIENT_SECRET": "keycloak-client-secret",
            "UPSTREAM_AUDIENCE": "mcp-server",
        },
        preset=KeycloakPreset,
        verifier=UpstreamJWTVerifier,
        claims={
            "aud": "mcp-server",
            "azp": "keycloak-client-id",
            "scope": "openid profile",
        },
        foreign_claims={
            "aud": "account",
            "azp": "keycloak-client-id",
            "scope": "openid profile",
        },
    ),
    Idp(
        name="entra",
        environment={
            "UPSTREAM_PROVIDER": "entra",
            "UPSTREAM_ISSUER_URL": ENTRA_ISSUER,
            "UPSTREAM_CLIENT_ID": "entra-client-id",
            "UPSTREAM_CLIENT_SECRET": "entra-client-secret",
            "UPSTREAM_REQUIRED_SCOPES": "read",
        },
        preset=EntraPreset,
        verifier=UpstreamJWTVerifier,
        claims={"aud": "api://entra-client-id", "scp": "read", "tid": ENTRA_TENANT},
        foreign_claims={
            "aud": "api://another-entra-app",
            "scp": "read",
            "tid": ENTRA_TENANT,
        },
    ),
]


@dataclass
class KeySet:
    """The IdP's key set, served from memory: rotate its keys or take it down."""

    keys: dict[str, RSAKeyPair] = field(default_factory=dict)
    down: bool = False
    status: int = 503
    """What the key set endpoint answers while it is down."""
    unreachable: bool = False
    """Fail at the transport while down, rather than answer ``status``."""
    fetches: int = 0

    def add(self, kid: str) -> RSAKeyPair:
        self.keys[kid] = RSAKeyPair.generate()
        return self.keys[kid]

    def serve(self, request: httpx2.Request) -> httpx2.Response:
        self.fetches += 1
        if self.down:
            if self.unreachable:
                raise httpx2.ConnectError("connection refused", request=request)
            return httpx2.Response(self.status, text="not a key set")
        jwks = []
        for kid, pair in self.keys.items():
            jwk = RSAKey.import_key(pair.public_key).as_dict()
            jwks.append({**jwk, "kid": kid, "use": "sig", "alg": "RS256"})
        return httpx2.Response(200, json={"keys": jwks})

    def client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=httpx2.MockTransport(self.serve))


@pytest.fixture
def discovery(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Serve the recorded discovery documents to FastMCP's discovery fetch.

    Yields the URLs fetched. An issuer without a recording answers 404.
    """
    documents = {
        f"{idp.discovery['issuer']}/.well-known/openid-configuration": idp.discovery
        for idp in IDPS
    }
    fetched: list[str] = []

    def get(url: str, **_: Any) -> httpx2.Response:
        fetched.append(url)
        request = httpx2.Request("GET", url)
        if url not in documents:
            return httpx2.Response(404, request=request)
        return httpx2.Response(200, json=documents[url], request=request)

    _clear_oidc_configuration_cache()
    monkeypatch.setattr("fastmcp.server.auth.oidc_proxy.httpx2.get", get)
    yield fetched
    _clear_oidc_configuration_cache()


@pytest.fixture
def key_set() -> KeySet:
    return KeySet()


def build(idp: Idp, key_set: KeySet, **overrides: str) -> OAuthProxy:
    settings = UpstreamSettings.from_env({**idp.environment, **overrides})
    return settings.build(
        BASE_URL,
        http_client=key_set.client(),
        jwt_signing_key=SIGNING_KEY,
        client_storage=MemoryStore(),
    )


def verifier_of(provider: OAuthProxy) -> JWTVerifier:
    verifier = provider._token_validator
    assert isinstance(verifier, JWTVerifier)
    return verifier


def mint(
    idp: Idp,
    pair: RSAKeyPair,
    kid: str,
    claims: dict[str, Any] | None = None,
    **extra: Any,
) -> str:
    """An access token as ``idp`` signs it, with ``extra`` claims on top."""
    return pair.create_token(
        subject="user-1",
        issuer=idp.discovery["issuer"],
        additional_claims={**(idp.claims if claims is None else claims), **extra},
        kid=kid,
    )


def thirty_seconds_later(verifier: JWTVerifier) -> None:
    """Move FastMCP's last key set fetch back past its 30-second wait."""
    assert verifier._jwks_last_refresh_attempt is not None
    verifier._jwks_last_refresh_attempt -= 31


by_name = pytest.mark.parametrize("idp", IDPS, ids=lambda idp: idp.name)


class TestDiscovery:
    @by_name
    def test_the_preset_reads_the_discovery_document(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        provider = build(idp, key_set)

        assert type(provider) is idp.preset
        assert discovery == [
            f"{idp.environment['UPSTREAM_ISSUER_URL']}/.well-known/openid-configuration"
        ]
        verifier = verifier_of(provider)
        assert type(verifier) is idp.verifier
        assert verifier.issuer == idp.discovery["issuer"]
        assert verifier.jwks_uri == idp.discovery["jwks_uri"]

    @by_name
    def test_a_trailing_slash_on_the_issuer_is_dropped(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        issuer = idp.environment["UPSTREAM_ISSUER_URL"]
        build(idp, key_set, UPSTREAM_ISSUER_URL=issuer + "/")
        assert discovery == [f"{issuer}/.well-known/openid-configuration"]

    @by_name
    def test_an_unreachable_discovery_document_stops_the_startup(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        issuer = idp.environment["UPSTREAM_ISSUER_URL"]
        unknown = {
            "cognito": issuer.replace("XXXXXXXXX", "YYYYYYYYY"),
            "keycloak": issuer.replace("acme", "unknown"),
            "entra": issuer.replace(ENTRA_TENANT, "unknown.example.com"),
        }[idp.name]
        with pytest.raises(httpx2.HTTPStatusError):
            build(idp, key_set, UPSTREAM_ISSUER_URL=unknown)

    @pytest.mark.parametrize(
        ("idp", "scopes"),
        [(IDPS[0], ["openid"]), (IDPS[1], ["openid"]), (IDPS[2], ["read"])],
        ids=lambda value: value.name if isinstance(value, Idp) else None,
    )
    def test_the_default_required_scopes(
        self, idp: Idp, scopes: list[str], key_set: KeySet, discovery: list[str]
    ):
        provider = build(idp, key_set)
        assert verifier_of(provider).required_scopes == scopes
        assert provider.required_scopes == scopes

    def test_entra_checks_the_audience_its_identifier_uri_names(
        self, key_set: KeySet, discovery: list[str]
    ):
        entra = IDPS[2]
        provider = build(entra, key_set, UPSTREAM_AUDIENCE="api://my-server")
        assert verifier_of(provider).audience == ["entra-client-id", "api://my-server"]


class TestTokens:
    @by_name
    async def test_a_token_the_idp_issued_to_this_app_is_accepted(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))

        accepted = await verifier.verify_token(mint(idp, pair, "key-1"))

        assert accepted is not None
        assert accepted.subject == "user-1"

    @by_name
    async def test_a_token_the_idp_issued_to_another_app_is_refused(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))

        token = mint(idp, pair, "key-1", idp.foreign_claims)

        assert await verifier.verify_token(token) is None

    @by_name
    async def test_a_token_of_another_issuer_is_refused(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))

        token = mint(idp, pair, "key-1", iss="https://idp.example.net")

        assert await verifier.verify_token(token) is None

    @by_name
    async def test_a_token_without_the_required_scope_is_refused(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        claims = {k: v for k, v in idp.claims.items() if k not in ("scope", "scp")}

        token = mint(idp, pair, "key-1", claims, scope="profile")

        assert await verifier.verify_token(token) is None

    @by_name
    async def test_a_rotated_key_is_fetched_when_a_token_names_it(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        first = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        assert await verifier.verify_token(mint(idp, first, "key-1")) is not None

        second = key_set.add("key-2")
        assert await verifier.verify_token(mint(idp, second, "key-2")) is None, (
            "FastMCP fetches the key set at most every 30 seconds"
        )
        thirty_seconds_later(verifier)

        assert await verifier.verify_token(mint(idp, second, "key-2")) is not None
        assert key_set.fetches == 2

    @by_name
    async def test_the_clock_skew_is_fastmcps(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        """30 seconds before ``nbf``, none after ``exp``; the README documents it.

        When a FastMCP release makes either configurable, this fails and the
        presets can offer an ``UPSTREAM_CLOCK_SKEW_SECONDS``.
        """
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        now = int(time.time())

        early = mint(idp, pair, "key-1", nbf=now + 20)
        late = mint(idp, pair, "key-1", exp=now - 5)

        assert await verifier.verify_token(early) is not None
        assert await verifier.verify_token(late) is None


class TestUnreachableKeySet:
    @by_name
    async def test_an_unreachable_key_set_is_not_an_invalid_token(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down = True

        with pytest.raises(TokenVerificationError, match="could not be fetched"):
            await verifier.verify_token(mint(idp, pair, "key-1"))
        # FastMCP waits before it fetches again; until then, the same answer.
        with pytest.raises(TokenVerificationError, match="next attempt"):
            await verifier.verify_token(mint(idp, pair, "key-1"))
        assert key_set.fetches == 1

    @by_name
    async def test_the_next_fetch_after_the_outage_succeeds(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down = True
        with pytest.raises(TokenVerificationError):
            await verifier.verify_token(mint(idp, pair, "key-1"))

        key_set.down = False
        thirty_seconds_later(verifier)

        assert await verifier.verify_token(mint(idp, pair, "key-1")) is not None

    @by_name
    async def test_a_key_the_reachable_key_set_lacks_stays_an_invalid_token(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        key_set.add("key-1")
        stranger = RSAKeyPair.generate()
        verifier = verifier_of(build(idp, key_set))

        assert await verifier.verify_token(mint(idp, stranger, "key-9")) is None
        # And within FastMCP's wait before the next fetch, still invalid.
        assert await verifier.verify_token(mint(idp, stranger, "key-9")) is None

    @by_name
    async def test_cached_keys_outlast_an_outage(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        assert await verifier.verify_token(mint(idp, pair, "key-1")) is not None

        key_set.down = True

        assert await verifier.verify_token(mint(idp, pair, "key-1")) is not None

    @by_name
    async def test_cached_keys_last_an_hour_after_the_last_fetch(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        assert await verifier.verify_token(mint(idp, pair, "key-1")) is not None

        key_set.down = True
        verifier._jwks_cache_time -= 3601  # FastMCP's cache TTL is one hour
        thirty_seconds_later(verifier)

        with pytest.raises(TokenVerificationError):
            await verifier.verify_token(mint(idp, pair, "key-1"))

    @pytest.mark.parametrize("status", [500, 502, 503, 504, 429])
    async def test_a_transient_answer_is_an_outage(
        self, status: int, key_set: KeySet, discovery: list[str]
    ):
        idp = IDPS[1]
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down, key_set.status = True, status

        with pytest.raises(TokenVerificationError):
            await verifier.verify_token(mint(idp, pair, "key-1"))

    async def test_a_transport_error_is_an_outage(
        self, key_set: KeySet, discovery: list[str]
    ):
        idp = IDPS[1]
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down, key_set.unreachable = True, True

        with pytest.raises(TokenVerificationError):
            await verifier.verify_token(mint(idp, pair, "key-1"))

    @pytest.mark.parametrize("status", [200, 401, 403, 404])
    async def test_a_lasting_failure_stays_an_invalid_token_and_is_logged(
        self,
        status: int,
        key_set: KeySet,
        discovery: list[str],
        caplog: pytest.LogCaptureFixture,
    ):
        """``200`` answers with a body that is not JSON."""
        idp = IDPS[1]
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down, key_set.status = True, status

        with caplog.at_level(logging.ERROR, logger="fastmcp_seaworthy.upstream"):
            assert await verifier.verify_token(mint(idp, pair, "key-1")) is None
            # And within FastMCP's wait before the next fetch, still invalid.
            assert await verifier.verify_token(mint(idp, pair, "key-1")) is None
        assert [record.levelno for record in caplog.records] == [logging.ERROR]
        assert "cannot be used" in caplog.text

    async def test_an_outage_is_logged_when_it_starts_and_ends(
        self, key_set: KeySet, discovery: list[str], caplog: pytest.LogCaptureFixture
    ):
        idp = IDPS[1]
        pair = key_set.add("key-1")
        verifier = verifier_of(build(idp, key_set))
        key_set.down = True

        with caplog.at_level(logging.DEBUG, logger="fastmcp_seaworthy.upstream"):
            for _ in range(3):
                with pytest.raises(TokenVerificationError):
                    await verifier.verify_token(mint(idp, pair, "key-1"))
                thirty_seconds_later(verifier)
            key_set.down = False
            assert await verifier.verify_token(mint(idp, pair, "key-1")) is not None

        levels = [
            record.levelno
            for record in caplog.records
            if record.levelno > logging.DEBUG
        ]
        assert levels == [logging.WARNING, logging.INFO]


@asynccontextmanager
async def serving(provider: OAuthProxy) -> AsyncGenerator[httpx2.AsyncClient]:
    server = FastMCP(name="upstream-test-server", auth=provider)

    @server.tool()
    def ping() -> str:
        return "pong"

    app = server.http_app(path="/mcp")
    async with (
        running(app),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url=BASE_URL
        ) as http,
    ):
        yield http


async def initialize(http: httpx2.AsyncClient, token: str) -> httpx2.Response:
    return await http.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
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
                "clientInfo": {"name": "upstream-test-client", "version": "1"},
            },
        },
    )


async def signed_in(provider: OAuthProxy, upstream_token: str) -> str:
    registered = client(REDIRECT_CLIENT_ID)
    await provider.register_client(registered)
    return await sign_in(provider, registered, upstream_token)


class TestOverHttp:
    """A request from a signed-in MCP client, through the whole HTTP stack."""

    @by_name
    async def test_the_signed_in_client_gets_through(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        provider = build(idp, key_set)
        async with serving(provider) as http:
            token = await signed_in(provider, mint(idp, pair, "key-1"))
            response = await initialize(http, token)
        assert response.status_code == 200

    @by_name
    async def test_an_unreachable_key_set_answers_503_with_retry_after(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        pair = key_set.add("key-1")
        provider = build(idp, key_set)
        key_set.down = True
        async with serving(provider) as http:
            token = await signed_in(provider, mint(idp, pair, "key-1"))
            response = await initialize(http, token)

        assert response.status_code == 503
        assert response.headers["Retry-After"] == str(RETRY_AFTER_SECONDS)
        assert response.json()["error"] == "temporarily_unavailable"

    @by_name
    async def test_an_upstream_token_the_idp_did_not_sign_answers_401(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        key_set.add("key-1")
        provider = build(idp, key_set)
        async with serving(provider) as http:
            forged = mint(idp, RSAKeyPair.generate(), "key-9")
            token = await signed_in(provider, forged)
            response = await initialize(http, token)
        assert response.status_code == 401


class TestMiddleware:
    @staticmethod
    def app(endpoint: Callable[..., Any]) -> Starlette:
        return Starlette(
            routes=[Route("/", endpoint)],
            middleware=[Middleware(VerificationUnavailableMiddleware)],  # type: ignore[arg-type]
        )

    @staticmethod
    async def get(app: Starlette) -> httpx2.Response:
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
        ) as http:
            return await http.get("/")

    async def test_other_requests_pass_untouched(self):
        async def ok(_request):
            return PlainTextResponse("ok")

        response = await self.get(self.app(ok))
        assert (response.status_code, response.text) == (200, "ok")

    async def test_other_errors_pass_through(self):
        async def broken(_request):
            raise LookupError("not ours")

        with pytest.raises(LookupError):
            await self.get(self.app(broken))

    async def test_an_error_after_the_response_started_is_not_masked(self):
        async def streaming(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            raise TokenVerificationError("too late")

        app = VerificationUnavailableMiddleware(streaming)
        with pytest.raises(TokenVerificationError):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
            ) as http:
                await http.get("/")

    async def test_the_lifespan_passes_through(self):
        events: list[str] = []

        async def inner(scope, receive, send):
            events.append(scope["type"])

        async def send(_message):
            pass

        await VerificationUnavailableMiddleware(inner)(
            {"type": "lifespan"}, asyncio.Queue().get, send
        )
        assert events == ["lifespan"]


class TestSettings:
    def test_unset_means_no_preset(self):
        assert UpstreamSettings.from_env({}) == UpstreamSettings()

    def test_build_without_a_provider_is_refused(self):
        with pytest.raises(ValueError, match="UPSTREAM_PROVIDER is not set"):
            UpstreamSettings().build(BASE_URL)

    def test_settings_without_a_provider_are_refused(self):
        with pytest.raises(ValueError) as refused:
            UpstreamSettings.from_env(
                {"UPSTREAM_CLIENT_ID": "id", "UPSTREAM_AUDIENCE": "aud"}
            )
        assert "UPSTREAM_PROVIDER must be one of" in str(refused.value)
        assert "UPSTREAM_CLIENT_ID, UPSTREAM_AUDIENCE are set" in str(refused.value)

    def test_the_secret_stays_out_of_the_repr(self):
        settings = UpstreamSettings.from_env(IDPS[0].environment)
        assert "cognito-client-secret" not in repr(settings)

    def test_scopes_split_on_spaces_and_commas(self):
        settings = UpstreamSettings.from_env(
            {**IDPS[2].environment, "UPSTREAM_REQUIRED_SCOPES": "read, write  admin"}
        )
        assert settings.required_scopes == ("read", "write", "admin")

    @pytest.mark.parametrize(
        "issuer",
        [
            "http://keycloak.example.com/realms/acme",
            "https://keycloak.example.com/realms/acme?x=1",
            "https://keycloak.example.com/auth",
        ],
    )
    def test_a_keycloak_issuer_that_is_no_realm_or_not_https_is_refused(
        self, issuer: str
    ):
        with pytest.raises(ValueError, match="UPSTREAM_ISSUER_URL"):
            UpstreamSettings.from_env(
                {**IDPS[1].environment, "UPSTREAM_ISSUER_URL": issuer}
            )

    @pytest.mark.parametrize(
        "issuer",
        [
            "http://localhost:8080/realms/acme",
            "http://127.0.0.1:8080/realms/acme",
            "https://sso.example.com/auth/realms/acme",
        ],
    )
    def test_a_local_or_legacy_keycloak_issuer_is_accepted(self, issuer: str):
        settings = UpstreamSettings.from_env(
            {**IDPS[1].environment, "UPSTREAM_ISSUER_URL": issuer}
        )
        assert settings.issuer_url == issuer

    def test_a_cognito_issuer_must_name_a_user_pool(self):
        with pytest.raises(ValueError, match="user-pool-id"):
            UpstreamSettings.from_env(
                {
                    **IDPS[0].environment,
                    "UPSTREAM_ISSUER_URL": "https://my-server.auth.eu-central-1.amazoncognito.com",
                }
            )

    @pytest.mark.parametrize("tenant", ["common", "organizations", "Consumers"])
    def test_an_entra_multi_tenant_authority_is_refused(self, tenant: str):
        with pytest.raises(ValueError, match="one tenant"):
            UpstreamSettings.from_env(
                {
                    **IDPS[2].environment,
                    "UPSTREAM_ISSUER_URL": f"https://login.microsoftonline.com/{tenant}/v2.0",
                }
            )

    def test_entra_without_an_api_scope_is_refused(self):
        with pytest.raises(ValueError, match="UPSTREAM_REQUIRED_SCOPES"):
            UpstreamSettings.from_env(
                {**IDPS[2].environment, "UPSTREAM_REQUIRED_SCOPES": "openid profile"}
            )

    def test_keycloak_and_entra_work_without_a_client_secret(self):
        for idp in IDPS[1:]:
            environment = dict(idp.environment)
            del environment["UPSTREAM_CLIENT_SECRET"]
            assert UpstreamSettings.from_env(environment).client_secret is None

    def test_cognito_without_a_client_secret_is_refused(self):
        environment = dict(IDPS[0].environment)
        del environment["UPSTREAM_CLIENT_SECRET"]
        with pytest.raises(ValueError, match="UPSTREAM_CLIENT_SECRET is required"):
            UpstreamSettings.from_env(environment)

    def test_the_entra_preset_refuses_an_issuer_of_another_idp(self):
        with pytest.raises(ValueError, match="UPSTREAM_ISSUER_URL for entra"):
            EntraPreset(
                issuer_url=KEYCLOAK_ISSUER,
                client_id="entra-client-id",
                required_scopes=["read"],
                base_url=BASE_URL,
            )

    def test_the_entra_preset_refuses_a_multi_tenant_authority(self):
        with pytest.raises(ValueError, match="one tenant"):
            EntraPreset(
                issuer_url="https://login.microsoftonline.com/common/v2.0",
                client_id="entra-client-id",
                client_secret="entra-client-secret",
                required_scopes=["read"],
                base_url=BASE_URL,
            )

    @pytest.mark.parametrize("scope", ["api://my-app/read", "my-app/read"])
    def test_an_entra_scope_with_the_identifier_uri_is_refused(self, scope: str):
        with pytest.raises(ValueError, match="UPSTREAM_AUDIENCE") as refused:
            UpstreamSettings.from_env(
                {**IDPS[2].environment, "UPSTREAM_REQUIRED_SCOPES": f"openid {scope}"}
            )
        assert "UPSTREAM_REQUIRED_SCOPES" in str(refused.value)

    @pytest.mark.parametrize("idp", IDPS[1:], ids=lambda idp: idp.name)
    def test_a_public_client_without_a_signing_key_names_both_variables(
        self, idp: Idp, discovery: list[str]
    ):
        environment = dict(idp.environment)
        del environment["UPSTREAM_CLIENT_SECRET"]
        with pytest.raises(ValueError) as refused:
            UpstreamSettings.from_env(environment).build(BASE_URL)
        assert "UPSTREAM_CLIENT_SECRET" in str(refused.value)
        assert "JWT_SIGNING_KEY" in str(refused.value)
        assert discovery == [], "refused before the IdP is asked"

    @pytest.mark.parametrize("idp", IDPS[1:], ids=lambda idp: idp.name)
    def test_a_public_client_with_a_signing_key_is_built(
        self, idp: Idp, key_set: KeySet, discovery: list[str]
    ):
        environment = dict(idp.environment)
        del environment["UPSTREAM_CLIENT_SECRET"]
        provider = UpstreamSettings.from_env(environment).build(
            BASE_URL, jwt_signing_key=SIGNING_KEY, client_storage=MemoryStore()
        )
        assert type(provider) is idp.preset
