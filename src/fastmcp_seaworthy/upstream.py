"""Presets for the upstream identity provider an ``OAuthProxy`` signs users in at.

A server behind FastMCP's OAuth proxy signs its users in at an upstream
identity provider (IdP) and checks that IdP's access token on every request.
This module configures that for Amazon Cognito, Keycloak and Microsoft Entra ID
from the same few environment variables::

    from fastmcp_seaworthy import (
        OAuthStateSettings,
        UpstreamSettings,
        build_client_storage,
    )

    state = OAuthStateSettings.from_env()
    storage = build_client_storage(state)
    auth = UpstreamSettings.from_env().build(
        "https://mcp.example.com", **state.provider_kwargs(storage)
    )

Each preset is a thin subclass of FastMCP's own provider
(``AWSCognitoProvider``, ``OIDCProxy``, ``AzureProvider``) and keeps its checks:
signature, ``exp``/``nbf``, issuer, audience and scopes, and a refresh of the
key set when a token names a key ID it does not know. What the presets add:

- Endpoints, issuer and key set location come from the IdP's OpenID Connect
  discovery document, for Entra ID too.
- When the IdP's key set cannot be fetched, the server answers ``503 Service
  Unavailable`` with ``Retry-After`` instead of ``401``. A ``401`` tells the
  MCP client its sign-in is gone, so a short IdP outage would sign every user
  out; a ``503`` tells it to try again.

The clock skew allowed between server and IdP is FastMCP's and cannot be
configured: a token counts as valid 30 seconds before its ``nbf`` and not one
second after its ``exp``.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, cast, get_args
from urllib.parse import urlsplit

import httpx2
from fastmcp.server.auth import TokenVerificationError
from fastmcp.server.auth.oidc_proxy import OIDCConfiguration, OIDCProxy
from fastmcp.server.auth.providers.aws import (
    AWSCognitoProvider,
    AWSCognitoTokenVerifier,
)
from fastmcp.server.auth.providers.azure import AzureProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from pydantic import AnyHttpUrl
from starlette.middleware import Middleware
from starlette.responses import JSONResponse

from .settings import SettingsError, Violations

if TYPE_CHECKING:
    from fastmcp.server.auth.oauth_proxy import OAuthProxy
    from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger(__name__)

UpstreamProviderName = Literal["cognito", "keycloak", "entra"]
"""The identity providers :class:`UpstreamSettings` has a preset for."""

RETRY_AFTER_SECONDS = 30
"""``Retry-After`` of the ``503``: FastMCP's minimum interval between two
fetches of the key set, so the retry is the first request that can succeed."""

_DISCOVERY_TIMEOUT_SECONDS = 10
_DISCOVERY_PATH = "/.well-known/openid-configuration"
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SEPARATORS = re.compile(r"[\s,]+")
_COGNITO_ISSUER = re.compile(
    r"https://cognito-idp\.(?P<region>[a-z0-9-]+)\.amazonaws\.com"
    r"/(?P<pool>[a-z0-9-]+_[A-Za-z0-9]+)"
)
_ENTRA_ISSUER = re.compile(
    r"https://(?P<authority>[A-Za-z0-9.-]+)/(?P<tenant>[^/]+)/v2\.0"
)
_ENTRA_MULTI_TENANT = {"common", "organizations", "consumers"}
_KEYCLOAK_ISSUER = re.compile(r"[^/]+(?:/[^/]+)*/realms/[^/]+")
_OIDC_SCOPES = {"openid", "profile", "email", "offline_access"}


class VerificationUnavailableMiddleware:
    """Answer a request whose token could not be checked with ``503``.

    FastMCP raises ``TokenVerificationError`` when a token's validity cannot be
    determined, for example because the IdP's key set is unreachable. Neither
    the MCP SDK's bearer authentication nor Starlette handles it, so without
    this middleware the request ends in ``500``. With it, the client gets
    ``503`` with ``Retry-After`` and an RFC 6749 ``temporarily_unavailable``
    error, and keeps its sign-in.

    The presets add it in front of their authentication middleware; a server
    with its own verifier that raises ``TokenVerificationError`` can add it to
    ``get_middleware`` the same way.

    Args:
        app: The ASGI application to wrap.
        retry_after_seconds: The ``Retry-After`` value.
    """

    def __init__(
        self, app: ASGIApp, retry_after_seconds: int = RETRY_AFTER_SECONDS
    ) -> None:
        self.app = app
        self.retry_after_seconds = retry_after_seconds

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def track(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, track)
        except TokenVerificationError as error:
            if started:
                raise
            # The verifier logs the outage once when it starts; one line per
            # request would flood the log for as long as it lasts.
            logger.debug("Token verification unavailable: %s", error)
            response = JSONResponse(
                {
                    "error": "temporarily_unavailable",
                    "error_description": (
                        "The identity provider could not be reached to check "
                        "the token; try again shortly."
                    ),
                },
                status_code=503,
                headers={"Retry-After": str(self.retry_after_seconds)},
            )
            await response(scope, receive, send)


def _is_outage(error: Exception) -> bool:
    """Whether a failed fetch of the key set is one that retrying can fix."""
    if isinstance(error, httpx2.TransportError):
        return True
    if isinstance(error, httpx2.HTTPStatusError):
        status = error.response.status_code
        return status >= 500 or status == 429
    return False


class _KeySetOutage(JWTVerifier):
    """Turn an unreachable key set into ``TokenVerificationError``.

    ``JWTVerifier`` reports a failed key set fetch as an invalid token, and for
    the next 30 seconds, while it waits before it fetches again, reports every
    token whose key is not cached the same way. Both become
    ``TokenVerificationError`` here, until a fetch succeeds again. A key that
    the fetched key set does not contain stays an invalid token.

    Only a failure that passes counts as unreachable: a transport error, a
    ``5xx`` or a ``429``. Any other answer (``401``, ``403``, ``404``, a body
    that is not a key set) will not go away by retrying, so it stays an invalid
    token, as in FastMCP, and is logged as an error.
    """

    _key_set_unreachable: bool = False

    async def _fetch_jwks(self) -> dict[str, Any]:
        try:
            key_set = await super()._fetch_jwks()
        except Exception as error:
            if not _is_outage(error):
                self._key_set_unreachable = False
                logger.error(
                    "The identity provider's key set at %s cannot be used (%s); "
                    "every token whose key is not cached is refused until it is "
                    "fixed",
                    self.jwks_uri,
                    error,
                )
                raise
            if not self._key_set_unreachable:
                logger.warning(
                    "The identity provider's key set at %s is unreachable (%s); "
                    "answering 503 until a fetch succeeds",
                    self.jwks_uri,
                    error,
                )
            else:
                logger.debug("Key set still unreachable: %s", error)
            self._key_set_unreachable = True
            raise TokenVerificationError(
                f"The identity provider's key set could not be fetched: {error}"
            ) from error
        if self._key_set_unreachable:
            logger.info(
                "The identity provider's key set at %s is reachable again",
                self.jwks_uri,
            )
        self._key_set_unreachable = False
        return key_set

    async def _get_jwks_key(self, kid: str | None) -> str:
        try:
            return await super()._get_jwks_key(kid)
        except ValueError as error:
            if self._key_set_unreachable:
                raise TokenVerificationError(
                    "The identity provider's key set could not be fetched "
                    "recently; the next attempt is due shortly"
                ) from error
            raise


class UpstreamJWTVerifier(_KeySetOutage):
    """FastMCP's ``JWTVerifier``, with an unreachable key set raising
    ``TokenVerificationError`` instead of rejecting the token."""


class CognitoJWTVerifier(_KeySetOutage, AWSCognitoTokenVerifier):
    """FastMCP's ``AWSCognitoTokenVerifier`` (``client_id`` in place of the
    ``aud`` claim Cognito access tokens lack), with an unreachable key set
    raising ``TokenVerificationError`` instead of rejecting the token."""


def _with_unavailable_middleware(middleware: list) -> list:
    return [Middleware(VerificationUnavailableMiddleware), *middleware]  # type: ignore[arg-type]


class CognitoPreset(AWSCognitoProvider):
    """``AWSCognitoProvider`` that answers ``503`` when the key set is unreachable.

    Args:
        http_client: Client the verifier fetches the key set with, for tests.
            Defaults to a new client per fetch.
        **kwargs: Passed to ``AWSCognitoProvider``.
    """

    def __init__(
        self, *, http_client: httpx2.AsyncClient | None = None, **kwargs: Any
    ) -> None:
        self._key_set_http_client = http_client
        super().__init__(**kwargs)

    def get_token_verifier(
        self,
        *,
        algorithm: str | None = None,
        audience: str | None = None,
        required_scopes: list[str] | None = None,
        timeout_seconds: int | None = None,
    ) -> CognitoJWTVerifier:
        return CognitoJWTVerifier(
            issuer=str(self.oidc_config.issuer),
            audience=audience or self.client_id,
            algorithm=algorithm,
            jwks_uri=str(self.oidc_config.jwks_uri),
            required_scopes=required_scopes,
            http_client=self._key_set_http_client,
        )

    def get_middleware(self) -> list:
        return _with_unavailable_middleware(super().get_middleware())


class KeycloakPreset(OIDCProxy):
    """``OIDCProxy`` for a Keycloak realm that answers ``503`` when the key set
    is unreachable.

    Args:
        issuer_url: The realm's issuer, ``https://<host>/realms/<realm>``.
        audience: Expected ``aud`` claim of the access tokens, or ``None`` to
            leave it unchecked.
        http_client: Client the verifier fetches the key set with, for tests.
            Defaults to a new client per fetch.
        **kwargs: Passed to ``OIDCProxy``.
    """

    def __init__(
        self,
        *,
        issuer_url: str,
        audience: str | None = None,
        http_client: httpx2.AsyncClient | None = None,
        **kwargs: Any,
    ) -> None:
        self._expected_audience = audience
        self._key_set_http_client = http_client
        super().__init__(config_url=issuer_url + _DISCOVERY_PATH, **kwargs)

    def get_token_verifier(
        self,
        *,
        algorithm: str | None = None,
        audience: str | None = None,
        required_scopes: list[str] | None = None,
        timeout_seconds: int | None = None,
    ) -> UpstreamJWTVerifier:
        return UpstreamJWTVerifier(
            jwks_uri=str(self.oidc_config.jwks_uri),
            issuer=str(self.oidc_config.issuer),
            algorithm=algorithm,
            audience=audience or self._expected_audience,
            required_scopes=required_scopes,
            http_client=self._key_set_http_client,
        )

    def get_middleware(self) -> list:
        return _with_unavailable_middleware(super().get_middleware())


class EntraPreset(AzureProvider):
    """``AzureProvider`` for one Entra ID tenant, configured from its discovery
    document, that answers ``503`` when the key set is unreachable.

    ``AzureProvider`` derives issuer and key set location from the tenant; this
    preset reads both from the tenant's discovery document instead, so a tenant
    given by its domain name is checked against the issuer its tokens carry.

    Args:
        issuer_url: The tenant's issuer, ``https://<authority>/<tenant>/v2.0``.
        http_client: Client the verifier fetches the key set with, for tests.
            Defaults to a new client per fetch.
        **kwargs: Passed to ``AzureProvider``.
    """

    def __init__(
        self,
        *,
        issuer_url: str,
        http_client: httpx2.AsyncClient | None = None,
        **kwargs: Any,
    ) -> None:
        # The same refusals as UpstreamSettings, for a preset built directly:
        # a multi-tenant authority's discovery document names the issuer with
        # a literal {tenantid}, which would refuse every token without failing
        # at startup.
        _check_issuer("entra", issuer_url)
        match = _ENTRA_ISSUER.fullmatch(issuer_url)
        assert match is not None
        discovery = OIDCConfiguration.get_oidc_configuration(
            AnyHttpUrl(issuer_url + _DISCOVERY_PATH),
            strict=None,
            timeout_seconds=_DISCOVERY_TIMEOUT_SECONDS,
        )
        super().__init__(
            tenant_id=match["tenant"],
            base_authority=match["authority"],
            token_issuer=str(discovery.issuer),
            http_client=http_client,
            **kwargs,
        )
        built = self._token_validator
        assert isinstance(built, JWTVerifier)
        self._token_validator = UpstreamJWTVerifier(
            jwks_uri=str(discovery.jwks_uri),
            issuer=built.issuer,
            audience=built.audience,
            algorithm=built.algorithm,
            required_scopes=built.required_scopes,
            http_client=http_client,
        )

    def get_middleware(self) -> list:
        return _with_unavailable_middleware(super().get_middleware())


def _split(raw: str | None) -> tuple[str, ...]:
    return tuple(entry for entry in _SEPARATORS.split(raw or "") if entry)


def _check_issuer(provider: UpstreamProviderName, issuer_url: str) -> None:
    def refused(rule: str) -> SettingsError:
        return SettingsError.of("UPSTREAM_ISSUER_URL", rule, issuer_url)

    try:
        parts = urlsplit(issuer_url)
        hostname = parts.hostname
    except ValueError:  # e.g. an unbalanced IPv6 bracket
        parts = hostname = None
    secure = parts is not None and (
        parts.scheme == "https"
        or (parts.scheme == "http" and hostname in _LOOPBACK_HOSTS)
    )
    if parts is None or not secure or not parts.netloc or parts.query or parts.fragment:
        raise refused(
            "must be an https:// URL without query or fragment (http:// only "
            "for localhost)"
        )
    if provider == "cognito" and not _COGNITO_ISSUER.fullmatch(issuer_url):
        raise refused(
            "for cognito must be "
            "https://cognito-idp.<region>.amazonaws.com/<user-pool-id>"
        )
    if provider == "keycloak" and not _KEYCLOAK_ISSUER.fullmatch(
        issuer_url.split("://", 1)[1]
    ):
        raise refused(
            "for keycloak must be the realm's issuer, https://<host>/realms/<realm>"
        )
    if provider == "entra":
        match = _ENTRA_ISSUER.fullmatch(issuer_url)
        if match is None:
            raise refused(
                "for entra must be https://login.microsoftonline.com/<tenant>/v2.0"
            )
        if match["tenant"].lower() in _ENTRA_MULTI_TENANT:
            raise refused(
                "for entra must name one tenant, by ID or domain, not "
                f"{match['tenant']!r}: tokens of a multi-tenant authority carry "
                "each user's own tenant as issuer, which leaves nothing to check "
                "them against"
            )


@dataclass(frozen=True)
class UpstreamSettings:
    """The upstream identity provider and the app registered at it.

    Unset, :attr:`provider` leaves the server to build its auth provider
    itself, and every other setting must be unset too.

    Attributes:
        provider: Which preset :meth:`build` uses. See
            :data:`UpstreamProviderName`.
        issuer_url: The IdP's issuer; its discovery document is read from
            ``<issuer_url>/.well-known/openid-configuration``. Cognito:
            ``https://cognito-idp.<region>.amazonaws.com/<user-pool-id>``.
            Keycloak: ``https://<host>/realms/<realm>``. Entra ID:
            ``https://login.microsoftonline.com/<tenant>/v2.0``, one tenant.
            A trailing slash is dropped.
        client_id: The app's client ID at the IdP.
        client_secret: The app's client secret. Required for Cognito; for
            Keycloak and Entra ID only when the app is a confidential client.
            Left out of ``repr()`` and every error message.
        required_scopes: Scopes every access token must carry. Unset, Cognito
            and Keycloak require ``openid``. Entra ID needs at least one scope
            of the app's own API, named without its identifier URI.
        audience: Keycloak: the ``aud`` every access token must carry, unset
            for no check. Entra ID: the app's identifier URI, which is both a
            valid ``aud`` and the prefix of its scopes, unset for
            ``api://<client_id>``. Cognito: must be unset; its access tokens
            have no ``aud``, so their ``client_id`` claim is checked against
            :attr:`client_id`.

    Raises:
        SettingsError: From construction, a ``ValueError`` for an unknown
            provider or a setting without a provider, or naming every setting
            the provider misses or cannot use.
    """

    provider: UpstreamProviderName | None = None
    issuer_url: str | None = None
    client_id: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    required_scopes: tuple[str, ...] = ()
    audience: str | None = None

    def __post_init__(self) -> None:
        providers = ", ".join(get_args(UpstreamProviderName))
        if self.provider is None:
            others = {
                "UPSTREAM_ISSUER_URL": self.issuer_url,
                "UPSTREAM_CLIENT_ID": self.client_id,
                "UPSTREAM_CLIENT_SECRET": self.client_secret,
                "UPSTREAM_REQUIRED_SCOPES": self.required_scopes,
                "UPSTREAM_AUDIENCE": self.audience,
            }
            set_ones = [name for name, value in others.items() if value]
            if set_ones:
                raise SettingsError.of(
                    "UPSTREAM_PROVIDER",
                    f"must be one of {providers}, since {', '.join(set_ones)} "
                    f"{'is' if len(set_ones) == 1 else 'are'} set",
                )
            return
        if self.provider not in get_args(UpstreamProviderName):
            # Which rules the other settings follow depends on the provider,
            # so there is nothing more to check without one.
            raise SettingsError.of(
                "UPSTREAM_PROVIDER", f"must be one of {providers}", str(self.provider)
            )
        found = Violations()
        required = f"is required for UPSTREAM_PROVIDER={self.provider}"
        if not self.issuer_url:
            found.add("UPSTREAM_ISSUER_URL", required)
        else:
            if self.issuer_url.endswith("/"):
                object.__setattr__(self, "issuer_url", self.issuer_url.rstrip("/"))
            with found.collect():
                _check_issuer(self.provider, cast("str", self.issuer_url))
        if not self.client_id:
            found.add("UPSTREAM_CLIENT_ID", required)
        if self.provider == "cognito":
            if not self.client_secret:
                found.add("UPSTREAM_CLIENT_SECRET", required)
            if self.audience:
                found.add(
                    "UPSTREAM_AUDIENCE",
                    "must be unset for cognito: Cognito access "
                    "tokens carry no aud claim, so their client_id claim is "
                    "checked against UPSTREAM_CLIENT_ID instead",
                )
        prefixed = [scope for scope in self.required_scopes if "/" in scope]
        if self.provider == "entra" and prefixed:
            found.add(
                "UPSTREAM_REQUIRED_SCOPES",
                "for entra must name scopes without the identifier URI, such as "
                "read rather than api://my-app/read; set the identifier URI in "
                "UPSTREAM_AUDIENCE",
                ", ".join(prefixed),
            )
        elif self.provider == "entra" and not set(self.required_scopes) - _OIDC_SCOPES:
            found.add(
                "UPSTREAM_REQUIRED_SCOPES",
                "for entra must name at least one scope "
                "of the app's own API, such as read: Entra ID access tokens "
                f"carry no {', '.join(sorted(_OIDC_SCOPES))} scope to check",
            )
        found.raise_if_any()

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> UpstreamSettings:
        """Read the settings from the environment, the same way in every consumer.

        ============================  ======================
        Variable                      Attribute
        ============================  ======================
        ``UPSTREAM_PROVIDER``         ``provider``
        ``UPSTREAM_ISSUER_URL``       ``issuer_url``
        ``UPSTREAM_CLIENT_ID``        ``client_id``
        ``UPSTREAM_CLIENT_SECRET``    ``client_secret``
        ``UPSTREAM_REQUIRED_SCOPES``  ``required_scopes``
        ``UPSTREAM_AUDIENCE``         ``audience``
        ============================  ======================

        Empty values count as unset. ``UPSTREAM_REQUIRED_SCOPES`` is a list
        separated by spaces or commas.

        Args:
            environ: Where to read from. Defaults to ``os.environ``.

        Raises:
            SettingsError: A ``ValueError`` naming every setting
                :class:`UpstreamSettings` refuses, not only the first.
        """
        env = os.environ if environ is None else environ
        return cls(
            provider=cast(
                "UpstreamProviderName | None", env.get("UPSTREAM_PROVIDER") or None
            ),
            issuer_url=env.get("UPSTREAM_ISSUER_URL") or None,
            client_id=env.get("UPSTREAM_CLIENT_ID") or None,
            client_secret=env.get("UPSTREAM_CLIENT_SECRET") or None,
            required_scopes=_split(env.get("UPSTREAM_REQUIRED_SCOPES")),
            audience=env.get("UPSTREAM_AUDIENCE") or None,
        )

    def build(
        self,
        base_url: str,
        *,
        http_client: httpx2.AsyncClient | None = None,
        **provider_kwargs: Any,
    ) -> OAuthProxy:
        """Build the preset's provider, reading the IdP's discovery document.

        Args:
            base_url: The server's public URL, as for any ``OAuthProxy``.
            http_client: Client the verifier fetches the key set with, for
                tests. Defaults to a new client per fetch.
            **provider_kwargs: Passed to the provider, such as
                :meth:`OAuthStateSettings.provider_kwargs
                <fastmcp_seaworthy.storage.OAuthStateSettings.provider_kwargs>`
                or ``redirect_path``.

        Raises:
            ValueError: When :attr:`provider` is unset, or for a client without
                :attr:`client_secret` and no ``jwt_signing_key`` among
                ``provider_kwargs``.
            Exception: Whatever FastMCP raises when the discovery document
                cannot be read, so a misconfigured IdP stops the server at
                startup.
        """
        if self.provider is None or self.issuer_url is None or not self.client_id:
            raise ValueError("UPSTREAM_PROVIDER is not set")
        if not self.client_secret and not provider_kwargs.get("jwt_signing_key"):
            # FastMCP refuses this too, but naming neither variable.
            raise ValueError(
                f"UPSTREAM_PROVIDER={self.provider} without UPSTREAM_CLIENT_SECRET "
                "requires JWT_SIGNING_KEY: the server signs its tokens with a key "
                "derived from one of them"
            )
        scopes = list(self.required_scopes) or None
        if self.provider == "cognito":
            match = _COGNITO_ISSUER.fullmatch(self.issuer_url)
            assert match is not None
            return CognitoPreset(
                user_pool_id=match["pool"],
                aws_region=match["region"],
                client_id=self.client_id,
                client_secret=cast("str", self.client_secret),
                required_scopes=scopes,
                base_url=base_url,
                http_client=http_client,
                **provider_kwargs,
            )
        if self.provider == "keycloak":
            return KeycloakPreset(
                issuer_url=self.issuer_url,
                audience=self.audience,
                client_id=self.client_id,
                client_secret=self.client_secret,
                required_scopes=scopes or ["openid"],
                base_url=base_url,
                http_client=http_client,
                **provider_kwargs,
            )
        return EntraPreset(
            issuer_url=self.issuer_url,
            client_id=self.client_id,
            client_secret=self.client_secret,
            required_scopes=cast("list[str]", scopes),
            identifier_uri=self.audience,
            base_url=base_url,
            http_client=http_client,
            **provider_kwargs,
        )


__all__ = [
    "RETRY_AFTER_SECONDS",
    "CognitoJWTVerifier",
    "CognitoPreset",
    "EntraPreset",
    "KeycloakPreset",
    "UpstreamJWTVerifier",
    "UpstreamProviderName",
    "UpstreamSettings",
    "VerificationUnavailableMiddleware",
]
