"""Tests for the allowlist of OAuth clients an ``OAuthProxy`` accepts."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import fastmcp
import httpx2
import pytest
from fastmcp import FastMCP
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from key_value.aio.stores.memory import MemoryStore
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette

from fastmcp_seaworthy import (
    ClientAllowlist,
    DynamicClientRegistration,
    SettingsError,
    build_host_router,
    shorten_client_id,
)
from fastmcp_seaworthy import _limits as limits_module

BASE_URL = "https://mcp.example.com"
UPSTREAM = "https://idp.example.com"
UPSTREAM_CLIENT_ID = "upstream-client-id"
CLAUDE = "https://claude.ai/oauth/mcp-oauth-client-metadata"
UNLISTED = "https://client.example.net/oauth/client-metadata.json"
REDIRECT_URI = "http://127.0.0.1:33418/callback"
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"


@pytest.fixture(autouse=True)
def _fast_key_derivation() -> Iterator[None]:
    """Cut FastMCP's PBKDF2 rounds for the signing key, a second per provider."""
    with patch.object(fastmcp.settings, "test_mode", True):
        yield


def make_provider(
    base_url: str = BASE_URL, store: MemoryStore | None = None, **kwargs
) -> OAuthProxy:
    """A plain ``OAuthProxy``: every IdP-specific subclass inherits the
    methods the allowlist wraps, and this one reaches no network."""
    return OAuthProxy(
        upstream_authorization_endpoint=f"{UPSTREAM}/authorize",
        upstream_token_endpoint=f"{UPSTREAM}/token",
        upstream_client_id=UPSTREAM_CLIENT_ID,
        upstream_client_secret="upstream-client-secret",
        token_verifier=StaticTokenVerifier(tokens={}),
        base_url=base_url,
        client_storage=store if store is not None else MemoryStore(),
        jwt_signing_key="a-signing-key-shared-by-every-replica",
        **kwargs,
    )


def dcr_client(client_id: str) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=client_id,
        redirect_uris=[AnyUrl(REDIRECT_URI)],
        token_endpoint_auth_method="none",
    )


def http_client(provider: OAuthProxy, source: str = "127.0.0.1") -> httpx2.AsyncClient:
    app = Starlette(routes=provider.get_routes("/mcp"))
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=(source, 50000)),
        base_url=BASE_URL,
    )


class TestValidation:
    def test_default_is_no_allowlist(self):
        allowlist = ClientAllowlist()
        assert not allowlist.enabled
        assert allowlist.allows(UNLISTED)

    def test_a_list_is_stored_as_a_tuple(self):
        allowlist = ClientAllowlist([CLAUDE])  # ty: ignore[invalid-argument-type]
        assert allowlist.client_ids == (CLAUDE,)
        hash(allowlist)

    @pytest.mark.parametrize(
        "entry",
        [
            "https://claude.ai/",
            "https://example.com/clients/",
            CLAUDE,
            "https://example.com:8443/client.json",
            UPSTREAM_CLIENT_ID,
        ],
    )
    def test_accepted_entries(self, entry):
        ClientAllowlist((entry,))

    @pytest.mark.parametrize(
        ("entry", "reason"),
        [
            ("https://claude.ai*", "wildcards are not supported"),
            ("*", "wildcards are not supported"),
            ("http://claude.ai/", "http:// URL"),
            ("https://claude.ai", "without a path"),
            ("https:///path/", "without a plain host"),
            ("https://user@claude.ai/", "without a plain host"),
            ("https://claude.ai/?x=1", "query or fragment"),
            ("https://claude.ai/#x", "query or fragment"),
            ("https://example.com/clients/../", "path segment"),
            ("https://example.com/clients/%2E%2E/", "path segment"),
            ("", "is empty"),
            ("a,b", "comma or whitespace"),
        ],
    )
    def test_malformed_entry_is_refused_naming_the_setting_not_the_entry(
        self, entry, reason
    ):
        with pytest.raises(ValueError, match=reason) as excinfo:
            ClientAllowlist((CLAUDE, entry))
        assert "ALLOWED_CLIENT_IDS entry 2" in str(excinfo.value)
        if len(entry) > 1:  # "*" is quoted in the reason itself
            assert entry not in str(excinfo.value)


class TestFromEnv:
    @pytest.mark.parametrize("environ", [{}, {"ALLOWED_CLIENT_IDS": ""}])
    def test_unset_or_empty_is_no_allowlist(self, environ):
        assert ClientAllowlist.from_env(environ) == ClientAllowlist()

    def test_entries_are_separated_by_commas_and_whitespace(self):
        """One line in a .env file, or a YAML block scalar in a manifest."""
        allowlist = ClientAllowlist.from_env(
            {"ALLOWED_CLIENT_IDS": f" {CLAUDE},\n  https://example.com/clients/ ,, x\n"}
        )
        assert allowlist.client_ids == (CLAUDE, "https://example.com/clients/", "x")

    def test_reads_os_environ_by_default(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("ALLOWED_CLIENT_IDS", CLAUDE)
        assert ClientAllowlist.from_env().client_ids == (CLAUDE,)

    def test_malformed_entry_fails_at_startup(self):
        with pytest.raises(ValueError, match="ALLOWED_CLIENT_IDS entry 1"):
            ClientAllowlist.from_env({"ALLOWED_CLIENT_IDS": "https://claude.ai*"})


class TestMatching:
    def test_exact_match(self):
        allowlist = ClientAllowlist((CLAUDE, UPSTREAM_CLIENT_ID))
        assert allowlist.allows(CLAUDE)
        assert allowlist.allows(UPSTREAM_CLIENT_ID)
        assert not allowlist.allows(UNLISTED)

    def test_an_exact_entry_is_not_a_prefix(self):
        allowlist = ClientAllowlist((CLAUDE,))
        assert not allowlist.allows(f"{CLAUDE}-other")
        assert not allowlist.allows(f"{CLAUDE}/other")

    def test_https_entry_ending_in_slash_is_a_prefix(self):
        allowlist = ClientAllowlist(("https://claude.ai/",))
        assert allowlist.allows(CLAUDE)
        assert allowlist.allows("https://claude.ai/another/client.json")

    def test_prefix_does_not_match_a_lookalike_host(self):
        """The reason entries end in '/' and globs are refused: a lookalike
        host is one anyone can register."""
        allowlist = ClientAllowlist(("https://claude.ai/",))
        assert not allowlist.allows("https://claude.ai.attacker.example/client.json")
        assert not allowlist.allows("https://claude.aiattacker.example/client.json")
        assert not allowlist.allows("https://claude.ai:8443/client.json")
        assert not allowlist.allows("http://claude.ai/client.json")

    def test_path_prefix_stays_within_its_path(self):
        allowlist = ClientAllowlist(("https://example.com/clients/",))
        assert allowlist.allows("https://example.com/clients/a.json")
        assert not allowlist.allows("https://example.com/clientsx/a.json")
        assert not allowlist.allows("https://example.com/uploads/a.json")

    @pytest.mark.parametrize(
        "client_id",
        [
            "https://example.com/clients/../uploads/a.json",
            "https://example.com/clients/%2e%2e/uploads/a.json",
            "https://example.com/clients/./a.json",
        ],
    )
    def test_dot_segments_cannot_escape_a_prefix(self, client_id):
        assert not ClientAllowlist(("https://example.com/clients/",)).allows(client_id)

    def test_an_opaque_entry_ending_in_slash_is_exact(self):
        allowlist = ClientAllowlist(("client/",))
        assert allowlist.allows("client/")
        assert not allowlist.allows("client/other")

    def test_comparison_is_case_sensitive(self):
        assert not ClientAllowlist((CLAUDE,)).allows(CLAUDE.upper())


class TestDescribe:
    def test_unset(self):
        assert "ALLOWED_CLIENT_IDS is not set" in ClientAllowlist().describe()

    def test_names_the_entries(self):
        description = ClientAllowlist((CLAUDE, UPSTREAM_CLIENT_ID)).describe()
        assert CLAUDE in description
        assert UPSTREAM_CLIENT_ID in description
        assert "registration disabled" in description


class TestApply:
    async def test_unset_keeps_every_client_and_registration(self):
        provider = make_provider()
        assert ClientAllowlist().apply(provider) is provider
        assert "get_client" not in vars(provider)
        assert provider.client_registration_options is not None
        assert provider.client_registration_options.enabled
        await provider.register_client(dcr_client("dcr-client"))
        assert await provider.get_client("dcr-client") is not None

    def test_without_limits_the_provider_is_untouched(self):
        provider = make_provider()
        no_limits = DynamicClientRegistration(
            max_registrations_per_ip=0,
            max_registrations=0,
            unused_registration_ttl_seconds=0,
        )
        ClientAllowlist(registration=no_limits).apply(provider)
        assert not {
            "get_client",
            "register_client",
            "get_routes",
            "exchange_authorization_code",
        } & set(vars(provider))

    def test_returns_the_same_provider(self):
        provider = make_provider()
        assert ClientAllowlist((CLAUDE,)).apply(provider) is provider

    def test_refuses_a_provider_that_is_not_an_oauth_proxy(self):
        with pytest.raises(TypeError, match="needs an OAuthProxy"):
            ClientAllowlist((CLAUDE,)).apply(
                InMemoryOAuthProvider(base_url=BASE_URL)  # ty: ignore[invalid-argument-type]
            )

    def test_refuses_to_apply_twice(self):
        provider = ClientAllowlist((CLAUDE,)).apply(make_provider())
        with pytest.raises(ValueError, match="already applied"):
            ClientAllowlist((UNLISTED,)).apply(provider)

    async def test_unlisted_cimd_client_is_rejected_without_being_fetched(
        self, caplog: pytest.LogCaptureFixture
    ):
        """Nothing outside the list makes the proxy issue an outbound request."""
        provider = ClientAllowlist(("https://claude.ai/",)).apply(make_provider())
        assert provider._cimd_manager is not None
        with (
            patch.object(provider._cimd_manager, "get_client", AsyncMock()) as fetch,
            caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"),
        ):
            assert await provider.get_client(UNLISTED) is None
            assert (
                await provider.get_client("https://claude.ai.attacker.example/c")
                is None
            )
        fetch.assert_not_awaited()
        # Attacker-chosen text: logged as a hash and its host, never in full.
        assert UNLISTED not in caplog.text
        assert "client.example.net" in caplog.text
        # In the public shortened form, so other records can be matched to it.
        assert shorten_client_id(UNLISTED) in caplog.text
        assert shorten_client_id("https://claude.ai.attacker.example/c") in caplog.text

    async def test_listed_cimd_client_is_fetched(self):
        provider = ClientAllowlist(("https://claude.ai/",)).apply(make_provider())
        assert provider._cimd_manager is not None
        resolved = dcr_client(CLAUDE)
        with patch.object(
            provider._cimd_manager, "get_client", AsyncMock(return_value=resolved)
        ) as fetch:
            assert await provider.get_client(CLAUDE) is resolved
        fetch.assert_awaited_once_with(CLAUDE)

    async def test_registration_is_refused(self, caplog: pytest.LogCaptureFixture):
        provider = ClientAllowlist((CLAUDE,)).apply(make_provider())
        with (
            caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"),
            pytest.raises(RegistrationError) as excinfo,
        ):
            await provider.register_client(dcr_client("dcr-client"))
        assert excinfo.value.error == "invalid_client_metadata"
        assert "registration" in caplog.text

    async def test_client_stored_before_the_allowlist_is_rejected(self):
        """A deployment that turns the allowlist on keeps its store, and with
        it every client that registered through DCR before."""
        store = MemoryStore()
        await make_provider(store=store).register_client(dcr_client("dcr-client"))
        assert await make_provider(store=store).get_client("dcr-client") is not None

        provider = ClientAllowlist((CLAUDE,)).apply(make_provider(store=store))
        assert await provider.get_client("dcr-client") is None

    async def test_upstream_client_id_is_accepted_only_when_listed(self):
        unlisted = ClientAllowlist((CLAUDE,)).apply(make_provider())
        assert await unlisted.get_client(UPSTREAM_CLIENT_ID) is None

        listed = ClientAllowlist(
            (UPSTREAM_CLIENT_ID,), upstream_client_redirect_uris=(REDIRECT_URI,)
        ).apply(make_provider())
        client = await listed.get_client(UPSTREAM_CLIENT_ID)
        assert client is not None
        assert client.client_id == UPSTREAM_CLIENT_ID


class TestUpstreamClientRedirectUris:
    """The upstream client_id is the one entry a client_id alone cannot pin
    down: FastMCP accepts any redirect URI for it."""

    def test_listing_the_upstream_client_id_without_redirect_uris_is_refused(self):
        with pytest.raises(ValueError, match="ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS"):
            ClientAllowlist((CLAUDE, UPSTREAM_CLIENT_ID)).apply(make_provider())

    def test_redirect_uris_without_client_ids_are_refused(self):
        with pytest.raises(ValueError, match="no effect without ALLOWED_CLIENT_IDS"):
            ClientAllowlist(upstream_client_redirect_uris=(REDIRECT_URI,))

    def test_empty_redirect_uri_entry_is_refused(self):
        with pytest.raises(ValueError, match="REDIRECT_URIS entry 2 is empty"):
            ClientAllowlist((CLAUDE,), upstream_client_redirect_uris=("x", ""))

    def test_from_env(self):
        allowlist = ClientAllowlist.from_env(
            {
                "ALLOWED_CLIENT_IDS": UPSTREAM_CLIENT_ID,
                "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS": (
                    "http://localhost:*, https://app.example.com/callback"
                ),
            }
        )
        assert allowlist.upstream_client_redirect_uris == (
            "http://localhost:*",
            "https://app.example.com/callback",
        )
        assert "https://app.example.com/callback" in allowlist.describe()

    def test_warns_when_the_upstream_client_id_is_not_listed(
        self, caplog: pytest.LogCaptureFixture
    ):
        with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"):
            ClientAllowlist(
                (CLAUDE,), upstream_client_redirect_uris=(REDIRECT_URI,)
            ).apply(make_provider())
        assert "has no effect" in caplog.text

    async def test_upstream_client_is_limited_to_the_listed_redirect_uris(self):
        provider = ClientAllowlist(
            (UPSTREAM_CLIENT_ID,), upstream_client_redirect_uris=("http://localhost:*",)
        ).apply(make_provider())
        client = await provider.get_client(UPSTREAM_CLIENT_ID)
        assert client is not None
        allowed = AnyUrl("http://localhost:33418/callback")
        assert client.validate_redirect_uri(allowed) == allowed
        with pytest.raises(InvalidRedirectUriError, match="not allowed"):
            client.validate_redirect_uri(AnyUrl("https://attacker.example/cb"))

    async def test_without_the_allowlist_fastmcp_accepts_any_redirect_uri(self):
        """The hole the setting closes, so this test notices if FastMCP
        ever closes it itself."""
        client = await make_provider().get_client(UPSTREAM_CLIENT_ID)
        assert client is not None
        evil = AnyUrl("https://attacker.example/cb")
        assert client.validate_redirect_uri(evil) == evil

    async def test_the_providers_own_restriction_still_applies(self):
        provider = ClientAllowlist(
            (UPSTREAM_CLIENT_ID,),
            upstream_client_redirect_uris=("http://localhost:*", "https://*"),
        ).apply(make_provider(allowed_client_redirect_uris=["http://localhost:*"]))
        client = await provider.get_client(UPSTREAM_CLIENT_ID)
        assert client is not None
        client.validate_redirect_uri(AnyUrl("http://localhost:33418/callback"))
        with pytest.raises(InvalidRedirectUriError):
            client.validate_redirect_uri(AnyUrl("https://app.example.com/callback"))

    @pytest.mark.parametrize(
        ("redirect_uri", "accepted"),
        [(REDIRECT_URI, True), ("https://attacker.example/cb", False)],
    )
    async def test_authorize_endpoint_enforces_them(self, redirect_uri, accepted):
        provider = ClientAllowlist(
            (UPSTREAM_CLIENT_ID,), upstream_client_redirect_uris=("http://127.0.0.1:*",)
        ).apply(make_provider())
        async with http_client(provider) as client:
            response = await client.get(
                "/authorize",
                params={
                    "client_id": UPSTREAM_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": "x" * 43,
                    "code_challenge_method": "S256",
                    "state": "state",
                },
            )
        location = response.headers.get("location", "")
        assert not location.startswith("https://attacker.example")
        if accepted:
            assert response.status_code in (302, 303, 307)
        else:
            assert response.status_code == 400

    async def test_cimd_clients_keep_their_own_redirect_uris(self):
        """A loopback CIMD client such as Claude Code is not narrowed to the
        upstream client's redirect URIs."""
        provider = ClientAllowlist(
            ("https://claude.ai/", UPSTREAM_CLIENT_ID),
            upstream_client_redirect_uris=("https://app.example.com/callback",),
        ).apply(make_provider())
        assert provider._cimd_manager is not None
        resolved = dcr_client(CLAUDE)
        with patch.object(
            provider._cimd_manager, "get_client", AsyncMock(return_value=resolved)
        ):
            assert await provider.get_client(CLAUDE) is resolved

    def test_warns_when_url_entries_cannot_match_without_cimd(
        self, caplog: pytest.LogCaptureFixture
    ):
        with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"):
            ClientAllowlist((CLAUDE,)).apply(make_provider(enable_cimd=False))
        assert "enable_cimd=False" in caplog.text


class TestOverHttp:
    async def test_metadata_advertises_no_registration_endpoint(self):
        """A client that sees no registration_endpoint does not try DCR, which
        could only end in an error; one that supports CIMD uses that."""
        provider = ClientAllowlist((CLAUDE,)).apply(make_provider())
        async with http_client(provider) as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
            register = await client.post(
                "/register", json={"redirect_uris": [REDIRECT_URI]}
            )
        assert "registration_endpoint" not in metadata
        assert metadata["client_id_metadata_document_supported"] is True
        assert register.status_code in (404, 405)

    async def test_without_allowlist_registration_stays_open(self):
        async with http_client(make_provider()) as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
            register = await client.post(
                "/register", json={"redirect_uris": [REDIRECT_URI]}
            )
        assert metadata["registration_endpoint"] == f"{BASE_URL}/register"
        assert register.status_code == 201

    @pytest.mark.parametrize(
        ("client_ids", "expected_error"),
        [
            # Listed: the client is found, and only the bogus token fails.
            (("dcr-client",), "invalid_grant"),
            # Removed from the list: refused before the token is looked at.
            ((CLAUDE,), "invalid_client"),
        ],
    )
    async def test_token_endpoint_refuses_a_removed_client(
        self, client_ids, expected_error
    ):
        """Removing an entry stops refresh too, not only new sign-ins."""
        store = MemoryStore()
        await make_provider(store=store).register_client(dcr_client("dcr-client"))
        provider = ClientAllowlist(client_ids).apply(make_provider(store=store))
        async with http_client(provider) as client:
            response = await client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "a-refresh-token",
                    "client_id": "dcr-client",
                },
            )
        assert response.status_code in (400, 401)
        assert response.json()["error"] == expected_error


async def test_per_hostname_providers_all_enforce_the_allowlist():
    """One allowlist, applied in the factory serve_http calls per hostname."""
    allowlist = ClientAllowlist((CLAUDE,))
    base_urls = [BASE_URL, "https://mcp.example.io"]
    providers: list[OAuthProxy] = []

    def auth_for(base_url: str) -> OAuthProxy:
        provider = allowlist.apply(make_provider(base_url))
        providers.append(provider)
        return provider

    router = build_host_router(FastMCP(name="test-server"), base_urls, auth_for)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=router), base_url="http://testserver"
    ) as client:
        for base_url in base_urls:
            host = base_url.removeprefix("https://")
            metadata = (
                await client.get(AS_METADATA_PATH, headers={"Host": host})
            ).json()
            assert metadata["issuer"] == f"{base_url}/"
            assert "registration_endpoint" not in metadata
    assert len(providers) == 2
    for provider in providers:
        assert await provider.get_client(UNLISTED) is None


def registration_body() -> dict:
    return {"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "none"}


def policy(**kwargs) -> DynamicClientRegistration:
    return DynamicClientRegistration(**kwargs)


class TestDynamicClientRegistrationSettings:
    def test_defaults(self):
        dcr = DynamicClientRegistration()
        assert dcr.enabled is None
        assert dcr.max_registrations_per_ip == 10
        assert dcr.max_registrations == 100
        assert dcr.quota_window_seconds == 3600
        assert dcr.unused_registration_ttl_seconds == 30 * 24 * 60 * 60

    @pytest.mark.parametrize("environ", [{}, {"DCR_ENABLED": ""}])
    def test_unset_is_the_default(self, environ):
        assert (
            DynamicClientRegistration.from_env(environ) == DynamicClientRegistration()
        )

    @pytest.mark.parametrize(
        ("raw", "enabled"),
        [
            ("auto", None),
            ("AUTO", None),
            ("true", True),
            ("True", True),
            ("false", False),
        ],
    )
    def test_mode(self, raw, enabled):
        assert (
            DynamicClientRegistration.from_env({"DCR_ENABLED": raw}).enabled is enabled
        )

    def test_unknown_mode_is_refused(self):
        with pytest.raises(ValueError, match="DCR_ENABLED must be auto, true or false"):
            DynamicClientRegistration.from_env({"DCR_ENABLED": "yes"})

    def test_limits_from_env(self):
        dcr = DynamicClientRegistration.from_env(
            {
                "DCR_MAX_REGISTRATIONS_PER_IP": "3",
                "DCR_MAX_REGISTRATIONS": "0",
                "DCR_QUOTA_WINDOW_SECONDS": "60",
                "DCR_UNUSED_REGISTRATION_TTL_SECONDS": " 86400 ",
            }
        )
        assert dcr == DynamicClientRegistration(
            max_registrations_per_ip=3,
            max_registrations=0,
            quota_window_seconds=60,
            unused_registration_ttl_seconds=86400,
        )

    @pytest.mark.parametrize(
        ("name", "raw"),
        [
            ("DCR_MAX_REGISTRATIONS_PER_IP", "ten"),
            ("DCR_MAX_REGISTRATIONS_PER_IP", "-1"),
            ("DCR_MAX_REGISTRATIONS", "1.5"),
            ("DCR_UNUSED_REGISTRATION_TTL_SECONDS", "-5"),
            ("DCR_QUOTA_WINDOW_SECONDS", "0"),
        ],
    )
    def test_invalid_limit_is_refused_naming_the_setting(self, name, raw):
        with pytest.raises(ValueError, match=name):
            DynamicClientRegistration.from_env({name: raw})

    def test_from_env_of_the_allowlist_reads_it(self):
        allowlist = ClientAllowlist.from_env(
            {"DCR_ENABLED": "false", "DCR_MAX_REGISTRATIONS": "5"}
        )
        assert allowlist.registration == DynamicClientRegistration(
            enabled=False, max_registrations=5
        )


class TestAllowlistAndRegistrationCombinations:
    """Allowlist yes/no times DCR auto/true/false."""

    @pytest.mark.parametrize(
        ("client_ids", "dcr_enabled", "registration_enabled"),
        [
            ((), None, True),
            ((), True, True),
            ((), False, False),
            ((CLAUDE,), None, False),
            ((CLAUDE,), False, False),
        ],
    )
    async def test_registration_endpoint_only_while_dcr_is_on(
        self, client_ids, dcr_enabled, registration_enabled
    ):
        allowlist = ClientAllowlist(
            client_ids, registration=policy(enabled=dcr_enabled)
        )
        assert allowlist.registration_enabled is registration_enabled
        provider = allowlist.apply(make_provider())
        async with http_client(provider) as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
            register = await client.post("/register", json=registration_body())
        if registration_enabled:
            assert metadata["registration_endpoint"] == f"{BASE_URL}/register"
            assert register.status_code == 201
        else:
            assert "registration_endpoint" not in metadata
            assert register.status_code in (404, 405)
            with pytest.raises(RegistrationError):
                await provider.register_client(dcr_client("dcr-client"))

    def test_allowlist_with_dcr_true_is_a_startup_error(self):
        with pytest.raises(
            ValueError,
            match="DCR_ENABLED must not be true together with ALLOWED_CLIENT_IDS",
        ):
            ClientAllowlist((CLAUDE,), registration=policy(enabled=True))

    def test_allowlist_with_dcr_true_from_env_is_a_startup_error(self):
        with pytest.raises(
            ValueError,
            match="DCR_ENABLED must not be true together with ALLOWED_CLIENT_IDS",
        ):
            ClientAllowlist.from_env(
                {"ALLOWED_CLIENT_IDS": CLAUDE, "DCR_ENABLED": "true"}
            )

    def test_the_conflict_is_reported_next_to_another_refused_dcr_value(self):
        with pytest.raises(SettingsError) as refused:
            ClientAllowlist.from_env(
                {
                    "ALLOWED_CLIENT_IDS": CLAUDE,
                    "DCR_ENABLED": "true",
                    "DCR_MAX_REGISTRATIONS": "many",
                }
            )

        assert [violation.name for violation in refused.value.violations] == [
            "DCR_ENABLED",
            "DCR_MAX_REGISTRATIONS",
        ]
        assert "together with ALLOWED_CLIENT_IDS" in str(refused.value)

    @pytest.mark.parametrize(
        ("allowlist", "expected"),
        [
            (ClientAllowlist(), "registration enabled, at most 10 per source"),
            (
                ClientAllowlist(registration=policy(enabled=False)),
                "disabled by DCR_ENABLED=false",
            ),
            (ClientAllowlist((CLAUDE,)), "registration disabled"),
            (
                ClientAllowlist(
                    registration=policy(
                        max_registrations_per_ip=0,
                        max_registrations=0,
                        unused_registration_ttl_seconds=0,
                    )
                ),
                "no registration quota; registrations never expire",
            ),
        ],
    )
    def test_describe(self, allowlist, expected):
        assert expected in allowlist.describe()


class TestTokenEndpointAuthMethods:
    """The proxy issues no client secrets, so it advertises no method that
    needs one, and private_key_jwt only where its token endpoint verifies it:
    for CIMD clients."""

    @pytest.mark.parametrize(
        ("allowlist", "enable_cimd", "expected"),
        [
            (ClientAllowlist(), True, ["none", "private_key_jwt"]),
            (ClientAllowlist(), False, ["none"]),
            (
                ClientAllowlist(registration=policy(enabled=False)),
                True,
                ["none", "private_key_jwt"],
            ),
            (ClientAllowlist((CLAUDE,)), True, ["none", "private_key_jwt"]),
            (ClientAllowlist((UPSTREAM_CLIENT_ID,), (REDIRECT_URI,)), False, ["none"]),
        ],
    )
    async def test_advertised_methods(self, allowlist, enable_cimd, expected):
        provider = allowlist.apply(make_provider(enable_cimd=enable_cimd))
        async with http_client(provider) as client:
            metadata = (await client.get(AS_METADATA_PATH)).json()
        assert metadata["token_endpoint_auth_methods_supported"] == expected

    async def test_a_registration_gets_no_secret(self):
        async with http_client(ClientAllowlist().apply(make_provider())) as client:
            body = {
                **registration_body(),
                "token_endpoint_auth_method": "client_secret_post",
            }
            registered = (await client.post("/register", json=body)).json()
        assert registered["token_endpoint_auth_method"] == "none"
        assert "client_secret" not in registered


class TestDcrOffWithoutAllowlist:
    """An open server that only wants CIMD clients."""

    def apply(self, store: MemoryStore | None = None) -> OAuthProxy:
        return ClientAllowlist(registration=policy(enabled=False)).apply(
            make_provider(store=store)
        )

    async def test_every_cimd_client_is_accepted(self):
        provider = self.apply()
        assert provider._cimd_manager is not None
        resolved = dcr_client(UNLISTED)
        with patch.object(
            provider._cimd_manager, "get_client", AsyncMock(return_value=resolved)
        ):
            assert await provider.get_client(UNLISTED) is resolved

    async def test_clients_registered_before_are_refused(
        self, caplog: pytest.LogCaptureFixture
    ):
        store = MemoryStore()
        await make_provider(store=store).register_client(dcr_client("dcr-client"))
        provider = self.apply(store)
        with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"):
            assert await provider.get_client("dcr-client") is None
        assert "DCR_ENABLED=false" in caplog.text
        assert "dcr-client" not in caplog.text

    async def test_the_upstream_client_id_keeps_fastmcps_behavior(self):
        client = await self.apply().get_client(UPSTREAM_CLIENT_ID)
        assert client is not None

    def test_refuses_a_provider_that_is_not_an_oauth_proxy(self):
        with pytest.raises(TypeError, match="needs an OAuthProxy"):
            ClientAllowlist(registration=policy(enabled=False)).apply(
                InMemoryOAuthProvider(base_url=BASE_URL)  # ty: ignore[invalid-argument-type]
            )

    def test_other_providers_are_untouched_while_dcr_is_on(self):
        provider = InMemoryOAuthProvider(base_url=BASE_URL)
        assert ClientAllowlist().apply(provider) is provider  # ty: ignore[invalid-argument-type]


class TestRegistrationQuota:
    async def register(self, provider: OAuthProxy, source: str) -> httpx2.Response:
        async with http_client(provider, source) as client:
            return await client.post("/register", json=registration_body())

    async def test_per_source_quota_refuses_the_next_registration(
        self, caplog: pytest.LogCaptureFixture
    ):
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=2, max_registrations=0)
        ).apply(make_provider())
        for _ in range(2):
            assert (await self.register(provider, "192.0.2.1")).status_code == 201
        with caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"):
            refused = await self.register(provider, "192.0.2.1")
        assert refused.status_code == 429
        assert refused.json()["error"] == "temporarily_unavailable"
        assert 1 <= int(refused.headers["Retry-After"]) <= 3600
        assert "quota" in caplog.text
        assert "192.0.2.1" not in caplog.text
        # Another source still has its own quota.
        assert (await self.register(provider, "192.0.2.2")).status_code == 201

    async def test_a_refusal_carries_the_cors_headers(self):
        """A browser-based client must be able to read the 429."""
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=1, max_registrations=0)
        ).apply(make_provider())
        assert (await self.register(provider, "192.0.2.1")).status_code == 201
        async with http_client(provider, "192.0.2.1") as client:
            refused = await client.post(
                "/register",
                json=registration_body(),
                headers={"Origin": "https://inspector.example.com"},
            )
        assert refused.status_code == 429
        assert refused.headers["Access-Control-Allow-Origin"] == "*"

    async def test_an_ipv6_slash_64_counts_as_one_source(self):
        """One subscriber usually holds a whole /64; each /128 must not get a
        quota of its own."""
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=2, max_registrations=0)
        ).apply(make_provider())
        assert (await self.register(provider, "2001:db8:1:2::1")).status_code == 201
        assert (await self.register(provider, "2001:db8:1:2::2")).status_code == 201
        refused = await self.register(provider, "2001:db8:1:2:ffff::3")
        assert refused.status_code == 429
        # Another /64 has its own quota.
        assert (await self.register(provider, "2001:db8:1:3::1")).status_code == 201

    @pytest.mark.parametrize(
        ("address", "source"),
        [
            ("192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"),
            ("unix-socket", "unix-socket"),
        ],
    )
    def test_quota_source(self, address, source):
        assert limits_module.source_unit(address) == source

    async def test_total_quota_refuses_the_next_registration(self):
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=0, max_registrations=3)
        ).apply(make_provider())
        for n in range(3):
            assert (await self.register(provider, f"192.0.2.{n}")).status_code == 201
        assert (await self.register(provider, "192.0.2.99")).status_code == 429

    async def test_quota_is_shared_by_replicas_sharing_a_store(self):
        store = MemoryStore()
        dcr = policy(max_registrations_per_ip=1)
        first = ClientAllowlist(registration=dcr).apply(make_provider(store=store))
        second = ClientAllowlist(registration=dcr).apply(make_provider(store=store))
        assert (await self.register(first, "192.0.2.1")).status_code == 201
        assert (await self.register(second, "192.0.2.1")).status_code == 429

    async def test_quota_resets_with_the_next_window(self, monkeypatch):
        now = 1_000_000 * 60.0
        monkeypatch.setattr(limits_module, "now", lambda: now)
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=1, quota_window_seconds=60)
        ).apply(make_provider())
        assert (await self.register(provider, "192.0.2.1")).status_code == 201
        refused = await self.register(provider, "192.0.2.1")
        assert refused.status_code == 429
        assert refused.headers["Retry-After"] == "60"
        now += 60
        assert (await self.register(provider, "192.0.2.1")).status_code == 201

    async def test_failed_registrations_do_not_count(self):
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=1)
        ).apply(make_provider())
        async with http_client(provider, "192.0.2.1") as client:
            invalid = await client.post(
                "/register", json={"redirect_uris": ["not a url"]}
            )
        assert invalid.status_code == 400
        assert (await self.register(provider, "192.0.2.1")).status_code == 201

    async def test_counters_hold_no_client_address(self):
        store = MemoryStore()
        provider = ClientAllowlist(
            registration=policy(max_registrations_per_ip=5)
        ).apply(make_provider(store=store))
        await self.register(provider, "192.0.2.1")
        keys = await store.keys(collection="fastmcp-seaworthy-dcr-quota")
        assert keys
        assert not any("192.0.2.1" in key for key in keys)


CLIENTS_COLLECTION = "mcp-oauth-proxy-clients"


class TestUnusedRegistrationExpiry:
    async def test_a_registration_expires_unless_used(self):
        store = MemoryStore()
        provider = ClientAllowlist(
            registration=policy(unused_registration_ttl_seconds=86400)
        ).apply(make_provider(store=store))
        await provider.register_client(dcr_client("dcr-client"))
        value, ttl = await store.ttl(key="dcr-client", collection=CLIENTS_COLLECTION)
        assert value is not None
        assert ttl is not None
        assert 86000 < ttl <= 86400

    async def test_an_unused_registration_disappears(self):
        store = MemoryStore()
        provider = ClientAllowlist(
            registration=policy(unused_registration_ttl_seconds=1)
        ).apply(make_provider(store=store))
        await provider.register_client(dcr_client("dcr-client"))
        assert await provider.get_client("dcr-client") is not None
        await asyncio.sleep(1.2)
        assert await provider.get_client("dcr-client") is None

    @pytest.mark.parametrize(
        "method", ["exchange_authorization_code", "exchange_identity_assertion"]
    )
    async def test_a_client_that_got_a_token_keeps_its_registration(self, method):
        store = MemoryStore()
        token = object()
        with patch.object(OAuthProxy, method, AsyncMock(return_value=token)):
            provider = ClientAllowlist(
                registration=policy(unused_registration_ttl_seconds=86400)
            ).apply(make_provider(store=store))
            await provider.register_client(dcr_client("dcr-client"))
            client = await provider.get_client("dcr-client")
            assert client is not None
            assert await getattr(provider, method)(client, object()) is token
        value, ttl = await store.ttl(key="dcr-client", collection=CLIENTS_COLLECTION)
        assert value is not None
        assert ttl is None

    async def test_a_failing_store_does_not_cost_the_client_its_token(
        self, caplog: pytest.LogCaptureFixture
    ):
        token = object()
        with patch.object(
            OAuthProxy, "exchange_authorization_code", AsyncMock(return_value=token)
        ):
            provider = ClientAllowlist().apply(make_provider())
            client = dcr_client("dcr-client")
            with (
                patch.object(
                    provider._client_store, "get", AsyncMock(side_effect=OSError)
                ),
                caplog.at_level(logging.WARNING, logger="fastmcp_seaworthy.clients"),
            ):
                assert (
                    await provider.exchange_authorization_code(
                        client,
                        object(),  # ty: ignore[invalid-argument-type]
                    )
                    is token
                )
        assert "Could not keep the registration" in caplog.text

    async def test_fastmcps_own_registration_lifetime_takes_precedence(self):
        store = MemoryStore()
        provider = ClientAllowlist(
            registration=policy(unused_registration_ttl_seconds=86400)
        ).apply(make_provider(store=store, client_registration_ttl_seconds=600))
        assert "register_client" not in vars(provider)
        await provider.register_client(dcr_client("dcr-client"))
        _, ttl = await store.ttl(key="dcr-client", collection=CLIENTS_COLLECTION)
        assert ttl is not None
        assert ttl <= 600


class TestShortenClientId:
    """The shortened form is public API: other packages name clients with it."""

    FORM = re.compile(r"sha256:[0-9a-f]{16}")

    @pytest.mark.parametrize(
        "client_id",
        [
            "",
            "my-client",
            "http://client.example.com/metadata",
            "https://",
            "https://b\u00fccher.example/metadata",
            "https://under_score.example.com/metadata",
            "https://[::1/metadata",
            "line one\nline two\r\x00\x1b[31m",
            # A short ID: Windows cannot hold a test ID this long in the
            # environment variable pytest names the running test in.
            pytest.param("x" * 100_000, id="very-long"),
        ],
    )
    def test_only_the_hash_without_a_usable_https_host(self, client_id: str):
        assert self.FORM.fullmatch(shorten_client_id(client_id))

    def test_the_hash_is_the_start_of_the_sha256_of_the_utf8_client_id(self):
        expected = hashlib.sha256(b"my-client").hexdigest()[:16]
        assert shorten_client_id("my-client") == f"sha256:{expected}"

    @pytest.mark.parametrize(
        ("client_id", "host"),
        [
            ("https://claude.ai/oauth/mcp-oauth-client-metadata", "claude.ai"),
            ("HTTPS://Client.Example.COM:8443/metadata", "client.example.com"),
            ("https://xn--bcher-kva.example/metadata", "xn--bcher-kva.example"),
        ],
    )
    def test_an_https_client_id_also_names_its_host(self, client_id: str, host: str):
        shortened = shorten_client_id(client_id)
        hashed, separator, rest = shortened.partition(" under ")
        assert self.FORM.fullmatch(hashed)
        assert separator
        assert rest == f"https://{host}/"

    def test_different_client_ids_are_told_apart(self):
        assert shorten_client_id("a") != shorten_client_id("b")
        assert shorten_client_id("a") == shorten_client_id("a")

    def test_the_result_is_one_printable_line(self):
        shortened = shorten_client_id("https://client.example.com/\nforged line")
        assert shortened.isprintable()

    def test_it_is_exported_from_the_package(self):
        import fastmcp_seaworthy

        assert fastmcp_seaworthy.shorten_client_id is shorten_client_id
