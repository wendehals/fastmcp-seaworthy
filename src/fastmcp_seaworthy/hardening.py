"""Harden the token state of an ``OAuthProxy``.

Why this exists
---------------
A server whose auth provider is an ``OAuthProxy`` issues its own access and
refresh tokens and keeps their state in ``client_storage``. FastMCP rotates
refresh tokens and detects the reuse of a rotated one, but a few guarantees a
production deployment needs are not on by default:

- A client that lost the response to a refresh, or sent it twice, is locked
  out: FastMCP rejects the second presentation. :class:`OAuthHardening`
  answers a repeat within a short grace period with the same new pair, and a
  parallel refresh with ``503`` and ``Retry-After`` while the first one runs.
  A rotated token presented after the grace period ends the whole grant.
- Access tokens follow the upstream token's lifetime and authorization codes
  live five minutes. Both are capped here: 900 and 60 seconds by default.
- ``/revoke`` exists only when the upstream IdP has a revocation endpoint,
  although revoking ends the grant locally either way. It is always offered
  here, and advertised for public clients.
- A token request naming another ``resource`` than the server, or carrying a
  PKCE code verifier of an impossible length, reaches the token logic.
- The OAuth routes take request bodies of any size and as many requests as
  anyone sends.

Every piece builds on ``OAuthProxy`` internals (its stores, ``_end_grant``,
``_fastmcp_access_token_expiry_seconds``), which is why it lives in this
library: a FastMCP release that changes them is fixed and tested here once.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import parse_qs, urlsplit

from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oauth_proxy.models import _hash_token
from mcp.server.auth.provider import RefreshToken
from mcp.server.auth.settings import RevocationOptions
from mcp.shared.auth import OAuthToken
from starlette.middleware.cors import CORSMiddleware
from starlette.routing import Route

from ._limits import (
    BodyTooLarge,
    FixedWindowCounter,
    StatusRecorder,
    declared_length,
    digest,
    now,
    oauth_error,
    proxy_hint,
    read_body,
    replay,
    source_key,
    too_many,
)
from .settings import Violations

if TYPE_CHECKING:
    from mcp.server.auth.provider import AuthorizationCode
    from mcp.shared.auth import OAuthClientInformationFull
    from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger(__name__)

ProxyT = TypeVar("ProxyT", bound=OAuthProxy)

_HARDENING_ATTRIBUTE = "_fastmcp_seaworthy_hardening"
"""Marks a provider :meth:`OAuthHardening.apply` has already wrapped."""

MAX_ACCESS_TOKEN_EXPIRY_SECONDS = 900
MAX_AUTHORIZATION_CODE_EXPIRY_SECONDS = 60
FASTMCP_REFRESH_REUSE_GRACE_SECONDS = 60
"""FastMCP only rejects a rotated refresh token presented this soon after its
rotation, and ends the grant later; ``refresh_grace_seconds`` cannot exceed it."""

PENDING_AUTHORIZATION_WINDOW_SECONDS = 15 * 60
"""How long FastMCP keeps an authorization transaction open."""

_IN_FLIGHT_TTL_SECONDS = 30
"""Upper bound on one refresh, should a replica die while holding the marker."""

_REPLAY_COLLECTION = "fastmcp-seaworthy-refresh-replay"
_IN_FLIGHT_COLLECTION = "fastmcp-seaworthy-refresh-in-flight"
_LIMITS_COLLECTION = "fastmcp-seaworthy-oauth-limits"

_CODE_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
"""RFC 7636 section 4.1: 43 to 128 unreserved characters."""


_IN_TOKEN_REQUEST: ContextVar[bool] = ContextVar(
    "fastmcp_seaworthy_in_token_request", default=False
)
"""Set while ``/token`` runs, where a refresh in flight is answered with 503.

Anything else that loads a refresh token through the provider, such as a
subclass or another route, gets the token as FastMCP loads it; only the token
guard turns :class:`RefreshInFlight` into a response."""


class RefreshInFlight(Exception):
    """Another refresh of the same refresh token is still running."""

    retry_after = 1


@dataclass(frozen=True)
class OAuthHardening:
    """Lifetimes, refresh ledger, revocation and request limits of an ``OAuthProxy``.

    Attributes:
        access_token_expiry_seconds: Lifetime of the access tokens the server
            issues, at most 900. Reaches FastMCP as
            ``fastmcp_access_token_expiry_seconds``; a lower value set on the
            provider is kept. The upstream token's lifetime still drives
            FastMCP's transparent upstream refresh.
        authorization_code_expiry_seconds: Lifetime of the authorization codes
            the server issues, at most 60.
        refresh_grace_seconds: How long after a refresh the previous refresh
            token may be presented once more, for instance after a lost
            response, and gets the same new pair; at most 60. Presented later,
            it ends the whole grant. ``0`` ends the grant on any reuse.
        max_request_body_bytes: Largest request body the OAuth routes accept;
            larger ones get ``413``. ``0`` turns the limit off.
        max_pending_authorizations: Authorizations one client may start from
            one source address within 15 minutes, the time FastMCP keeps one
            open; more get ``429``. Every started authorization counts, also
            one that completed since. Counted per client and address, so one
            address cannot exhaust the budget of a well-known client such as
            Claude's for everyone else. ``0`` turns the limit off.
        max_token_requests_per_ip: Requests one source address may send to
            ``/token`` per rate-limit window; more get ``429``. ``0`` turns the
            limit off.

    The limits count an IPv4 address or an IPv6 /64 as one source, and they
    are on by default. Behind a reverse proxy, the server must trust its
    ``X-Forwarded-For`` (uvicorn's ``FORWARDED_ALLOW_IPS``), or every client
    counts as the proxy and all of them share one budget; a refusal of a
    private address says so in the log.
        rate_limit_window_seconds: The fixed window ``max_token_requests_per_ip``
            counts in.

    The ledger and the counters live in the provider's ``client_storage``, so
    every replica sharing a store shares them. A refresh holds a lock in its
    process and a marker in the store: a parallel refresh of the same token
    gets ``503`` in the same process, and almost always on another replica;
    should two replicas pass at the same instant, FastMCP's atomic claim still
    lets only one of them rotate, and the other gets ``invalid_grant``.

    Raises:
        SettingsError: From construction, a ``ValueError`` naming every value
            out of its range.
    """

    access_token_expiry_seconds: int = MAX_ACCESS_TOKEN_EXPIRY_SECONDS
    authorization_code_expiry_seconds: int = MAX_AUTHORIZATION_CODE_EXPIRY_SECONDS
    refresh_grace_seconds: int = 5
    max_request_body_bytes: int = 64 * 1024
    max_pending_authorizations: int = 10
    max_token_requests_per_ip: int = 60
    rate_limit_window_seconds: int = 60

    def __post_init__(self) -> None:
        ranges = {
            "access_token_expiry_seconds": (1, MAX_ACCESS_TOKEN_EXPIRY_SECONDS),
            "authorization_code_expiry_seconds": (
                1,
                MAX_AUTHORIZATION_CODE_EXPIRY_SECONDS,
            ),
            "refresh_grace_seconds": (0, FASTMCP_REFRESH_REUSE_GRACE_SECONDS),
            "max_request_body_bytes": (0, None),
            "max_pending_authorizations": (0, None),
            "max_token_requests_per_ip": (0, None),
            "rate_limit_window_seconds": (1, None),
        }
        found = Violations()
        for field in fields(self):
            value = getattr(self, field.name)
            variable = _ENV_NAMES[field.name]
            if isinstance(value, bool) or not isinstance(value, int):
                found.add(variable, "must be a whole number", repr(value))
                continue
            low, high = ranges[field.name]
            if value < low or (high is not None and value > high):
                rule = (
                    f"between {low} and {high}"
                    if high is not None
                    else f"{low} or more"
                )
                found.add(variable, f"must be {rule}", str(value))
        found.raise_if_any()

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> OAuthHardening:
        """Read the settings from the environment, the same way in every consumer.

        ===========================================  =====================================
        Variable                                     Attribute (default)
        ===========================================  =====================================
        ``OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS``        ``access_token_expiry_seconds`` (900)
        ``OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS``  ``authorization_code_expiry_seconds``
                                                     (60)
        ``OAUTH_REFRESH_GRACE_SECONDS``              ``refresh_grace_seconds`` (5)
        ``OAUTH_MAX_REQUEST_BODY_BYTES``             ``max_request_body_bytes`` (65536)
        ``OAUTH_MAX_PENDING_AUTHORIZATIONS``         ``max_pending_authorizations`` (10)
        ``OAUTH_MAX_TOKEN_REQUESTS_PER_IP``          ``max_token_requests_per_ip`` (60)
        ``OAUTH_RATE_LIMIT_WINDOW_SECONDS``          ``rate_limit_window_seconds`` (60)
        ===========================================  =====================================

        Empty values count as unset.

        Args:
            environ: Where to read from. Defaults to ``os.environ``.

        Raises:
            SettingsError: A ``ValueError`` naming every value that is not a
                whole number or out of range, not only the first.
        """
        env = os.environ if environ is None else environ
        found = Violations()
        values: dict[str, Any] = {}
        for name, variable in _ENV_NAMES.items():
            raw = env.get(variable)
            if not raw:
                continue
            try:
                values[name] = int(raw.strip())
            except ValueError:
                # The default stands in, so the other values are still checked.
                found.add(variable, "must be a whole number", raw)
        return found.finish(lambda: cls(**values))

    def describe(self) -> str:
        """Name the settings, for the startup log."""

        def limit(value: int, unit: str) -> str:
            return f"{value} {unit}" if value else "unlimited"

        return (
            f"OAuth tokens: access tokens live {self.access_token_expiry_seconds}s, "
            f"authorization codes {self.authorization_code_expiry_seconds}s; "
            f"refresh grace {self.refresh_grace_seconds}s; revocation offered; "
            f"request bodies {limit(self.max_request_body_bytes, 'bytes')}; "
            "pending authorizations per client and address "
            f"{limit(self.max_pending_authorizations, 'per 15 min')}; "
            "token requests per address "
            f"{limit(self.max_token_requests_per_ip, f'per {self.rate_limit_window_seconds}s')}"
        )

    def apply(self, provider: ProxyT) -> ProxyT:
        """Enforce the settings on ``provider``, and return it.

        Call it on every provider before its routes are built -- in the
        ``auth_for`` factory handed to :func:`~fastmcp_seaworthy.serve.serve_http`,
        for instance. It combines with :meth:`ClientAllowlist.apply
        <fastmcp_seaworthy.clients.ClientAllowlist.apply>` in either order.

        Raises:
            TypeError: If ``provider`` is not an ``OAuthProxy``: any other
                provider leaves the IdP as the authorization server, which
                issues the tokens and so owns their lifetimes.
            ValueError: If the hardening was already applied to ``provider``.
        """
        if not isinstance(provider, OAuthProxy):
            raise TypeError(
                "OAuthHardening.apply needs an OAuthProxy; with any other "
                "provider the IdP issues the tokens, so harden them there"
            )
        if getattr(provider, _HARDENING_ATTRIBUTE, None) is not None:
            raise ValueError("OAuthHardening is already applied to this provider")

        configured = provider._fastmcp_access_token_expiry_seconds
        provider._fastmcp_access_token_expiry_seconds = min(
            configured or self.access_token_expiry_seconds,
            self.access_token_expiry_seconds,
        )
        # Read when the routes are built: the SDK mounts /revoke and advertises
        # revocation_endpoint. Revoking ends the grant locally whether or not
        # the IdP can revoke too (OAuthProxy.revoke_token).
        if (
            provider.revocation_options is None
            or not provider.revocation_options.enabled
        ):
            provider.revocation_options = RevocationOptions(enabled=True)

        self._limit_authorization_codes(provider)
        _RefreshLedger(provider, self.refresh_grace_seconds).install()
        self._guard_routes(provider)
        setattr(provider, _HARDENING_ATTRIBUTE, self)
        return provider

    def _limit_authorization_codes(self, provider: OAuthProxy) -> None:
        """Refuse a code older than ``authorization_code_expiry_seconds``.

        FastMCP stores codes for five minutes; the code records when it was
        issued, so the shorter lifetime is enforced when it is redeemed.
        """
        expiry = self.authorization_code_expiry_seconds
        load = provider.load_authorization_code
        code_store = provider._code_store

        async def load_authorization_code(
            client: OAuthClientInformationFull, authorization_code: str
        ) -> AuthorizationCode | None:
            loaded = await load(client, authorization_code)
            if loaded is None:
                return None
            stored = await code_store.get(key=authorization_code)
            if stored is None:
                return loaded
            deadline = stored.created_at + expiry
            if now() > deadline:
                logger.info("Refused an expired authorization code")
                await code_store.delete(key=authorization_code)
                return None
            return loaded.model_copy(
                update={"expires_at": min(loaded.expires_at, deadline)}
            )

        vars(provider).update(load_authorization_code=load_authorization_code)

    def _guard_routes(self, provider: OAuthProxy) -> None:
        store = provider._client_storage
        token_counter = FixedWindowCounter(
            store, _LIMITS_COLLECTION, self.rate_limit_window_seconds
        )
        pending_counter = FixedWindowCounter(
            store, _LIMITS_COLLECTION, PENDING_AUTHORIZATION_WINDOW_SECONDS
        )
        body_limit = self.max_request_body_bytes or None
        build_routes = provider.get_routes

        def wrap(route: Route) -> Route:
            app: ASGIApp = route.app
            # The guards go inside the SDK's CORS layer, so their refusals
            # carry its headers and a browser-based client can read them.
            cors = app if isinstance(app, CORSMiddleware) else None
            if cors is not None:
                app = cors.app
            path = route.path
            if path.endswith("/token"):
                app = _TokenGuard(
                    app, provider, token_counter, self.max_token_requests_per_ip
                )
            elif path.endswith("/authorize"):
                app = _AuthorizeGuard(
                    app, pending_counter, self.max_pending_authorizations
                )
            elif path.endswith("/revoke"):
                app = _PublicClientRevocation(app)
            elif path.startswith("/.well-known/oauth-authorization-server"):
                app = _PublicRevocation(app)
            app = _BodyLimit(app, body_limit)
            if cors is not None:
                cors.app = app
                app = cors
            # A new Route whose endpoint is the wrapper, an ASGI app rather
            # than a function: the well-known routes FastMCP derives from
            # these copy the endpoint, and keep the wrappers with it.
            return Route(
                path,
                endpoint=app,
                methods=route.methods,
                name=route.name,
                include_in_schema=route.include_in_schema,
            )

        def get_routes(mcp_path: str | None = None) -> list[Route]:
            return [
                wrap(route) if isinstance(route, Route) else route
                for route in build_routes(mcp_path)
            ]

        vars(provider).update(get_routes=get_routes)


_ENV_NAMES = {
    "access_token_expiry_seconds": "OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS",
    "authorization_code_expiry_seconds": "OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS",
    "refresh_grace_seconds": "OAUTH_REFRESH_GRACE_SECONDS",
    "max_request_body_bytes": "OAUTH_MAX_REQUEST_BODY_BYTES",
    "max_pending_authorizations": "OAUTH_MAX_PENDING_AUTHORIZATIONS",
    "max_token_requests_per_ip": "OAUTH_MAX_TOKEN_REQUESTS_PER_IP",
    "rate_limit_window_seconds": "OAUTH_RATE_LIMIT_WINDOW_SECONDS",
}


class _RefreshLedger:
    """Grace period, lock and reuse detection around FastMCP's refresh.

    FastMCP rotates the refresh token on every refresh, lets only one of two
    concurrent refreshes rotate (an atomic claim in the store), and ends the
    grant when a rotated token comes back more than 60 seconds later. On top
    of that the ledger keeps, keyed by a hash of the token, the response of
    each refresh for ``grace`` seconds and a marker while a refresh runs.
    """

    def __init__(self, provider: OAuthProxy, grace: int):
        self._provider = provider
        self._store = provider._client_storage
        self._grace = grace
        self._in_process: set[str] = set()

    def install(self) -> None:
        load = self._provider.load_refresh_token
        exchange = self._provider.exchange_refresh_token

        async def load_refresh_token(
            client: OAuthClientInformationFull, refresh_token: str
        ) -> RefreshToken | None:
            key = digest(refresh_token, 64)
            if _IN_TOKEN_REQUEST.get() and await self._in_flight(key):
                raise RefreshInFlight
            replayed = await self._replayed(client, key)
            if replayed is not None:
                # The token was rotated a moment ago; hand the SDK what it
                # checks (owner and scopes), the exchange returns the pair.
                return RefreshToken(
                    token=refresh_token,
                    client_id=client.client_id or "",
                    scopes=replayed.scope.split() if replayed.scope else [],
                    expires_at=None,
                )
            loaded = await load(client, refresh_token)
            if loaded is None:
                await self._end_grant_on_reuse(client, refresh_token)
            return loaded

        async def exchange_refresh_token(
            client: OAuthClientInformationFull,
            refresh_token: RefreshToken,
            scopes: list[str],
        ) -> OAuthToken:
            key = digest(refresh_token.token, 64)
            replayed = await self._replayed(client, key)
            if replayed is not None:
                logger.info(
                    "Repeated refresh within the grace period; returned the same "
                    "token pair again"
                )
                return replayed
            # try/finally rather than a context manager: the SDK's TokenError
            # is a frozen dataclass, which a context manager re-raising it
            # would try to give a new __traceback__.
            await self._claim(key)
            try:
                token = await exchange(client, refresh_token, scopes)
                try:
                    await self._remember(key, client, refresh_token.token, token)
                except Exception:
                    # FastMCP has rotated already: the pair is the client's
                    # only valid one, so it must reach the client. Without
                    # the record, a repeat gets invalid_grant instead.
                    logger.warning(
                        "Could not record a refresh for the grace period",
                        exc_info=True,
                    )
            finally:
                await self._release(key)
            return token

        vars(self._provider).update(
            load_refresh_token=load_refresh_token,
            exchange_refresh_token=exchange_refresh_token,
        )

    async def _in_flight(self, key: str) -> bool:
        if key in self._in_process:
            return True
        return (
            await self._store.get(key=key, collection=_IN_FLIGHT_COLLECTION)
        ) is not None

    async def _claim(self, key: str) -> None:
        """Take the lock of ``key``, or raise :class:`RefreshInFlight`.

        Checked and taken without an await in between, so it is exact within
        this process; the store marker covers the other replicas.
        """
        if key in self._in_process:
            raise RefreshInFlight
        self._in_process.add(key)
        try:
            if await self._store.get(key=key, collection=_IN_FLIGHT_COLLECTION):
                raise RefreshInFlight
            await self._store.put(
                key=key,
                value={"since": now()},
                collection=_IN_FLIGHT_COLLECTION,
                ttl=_IN_FLIGHT_TTL_SECONDS,
            )
        except BaseException:
            self._in_process.discard(key)
            raise

    async def _release(self, key: str) -> None:
        self._in_process.discard(key)
        await self._store.delete(key=key, collection=_IN_FLIGHT_COLLECTION)

    async def _remember(
        self,
        key: str,
        client: OAuthClientInformationFull,
        refresh_token: str,
        token: OAuthToken,
    ) -> None:
        if not self._grace:
            return
        rotated = await self._provider._rotated_refresh_store.get(
            key=_hash_token(refresh_token)
        )
        # The store encrypts every value, so the pair is no easier to read
        # here than the upstream tokens next to it.
        await self._store.put(
            key=key,
            value={
                "client_id": client.client_id,
                "issued_at": now(),
                "grant_id": rotated.upstream_token_id if rotated else None,
                "token": token.model_dump(mode="json", exclude_none=True),
            },
            collection=_REPLAY_COLLECTION,
            ttl=self._grace + 1,
        )

    async def _replayed(
        self, client: OAuthClientInformationFull, key: str
    ) -> OAuthToken | None:
        if not self._grace:
            return None
        record = await self._store.get(key=key, collection=_REPLAY_COLLECTION)
        if not record or record.get("client_id") != client.client_id:
            return None
        issued_at = record.get("issued_at")
        if not isinstance(issued_at, int | float) or now() - issued_at > self._grace:
            return None
        grant_id = record.get("grant_id")
        if grant_id and await self._provider._ended_grant_store.get(key=grant_id):
            return None  # Revoked since: the pair is dead.
        return OAuthToken.model_validate(record["token"])

    async def _end_grant_on_reuse(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> None:
        """End the grant of a rotated token presented after the grace period.

        FastMCP does the same, but only 60 seconds after the rotation.
        """
        provider = self._provider
        rotated = await provider._rotated_refresh_store.get(
            key=_hash_token(refresh_token)
        )
        if rotated is None or rotated.client_id != client.client_id:
            return
        age = now() - rotated.rotated_at
        if age <= self._grace or age > FASTMCP_REFRESH_REUSE_GRACE_SECONDS:
            return  # A duplicate, or FastMCP has just ended the grant itself.
        upstream = await provider._upstream_token_store.get(
            key=rotated.upstream_token_id
        )
        if upstream is not None and upstream.refresh_token:
            await provider._revoke_upstream(upstream.refresh_token)
        await provider._end_grant(rotated.upstream_token_id)
        logger.warning(
            "Rotated refresh token reused %ds after its rotation; ended its grant",
            math.floor(age),
        )


class _BodyLimit:
    """Refuse request bodies larger than ``limit`` bytes with ``413``."""

    def __init__(self, app: ASGIApp, limit: int | None):
        self._app = app
        self._limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self._limit is None:
            await self._app(scope, receive, send)
            return
        length = declared_length(scope)
        try:
            if length is not None and length > self._limit:
                raise BodyTooLarge
            body = await read_body(receive, self._limit)
        except BodyTooLarge:
            await oauth_error(413, "invalid_request", "Request body too large")(
                scope, receive, send
            )
            return
        await self._app(scope, replay(body, receive), send)


class _TokenGuard:
    """Rate limit, PKCE and ``resource`` checks in front of ``/token``."""

    def __init__(
        self,
        app: ASGIApp,
        provider: OAuthProxy,
        counter: FixedWindowCounter,
        per_ip: int,
    ):
        self._app = app
        self._provider = provider
        self._counter = counter
        self._per_ip = per_ip

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self._app(scope, receive, send)
            return
        if self._per_ip:
            key = f"token:{source_key(scope)}"
            retry_after = await self._counter.retry_after([(key, self._per_ip)])
            if retry_after is not None:
                logger.warning(
                    "Refused a token request: OAUTH_MAX_TOKEN_REQUESTS_PER_IP used up%s",
                    proxy_hint(scope),
                )
                await too_many(retry_after, "token requests")(scope, receive, send)
                return
            await self._counter.record([key])

        body = await read_body(receive, None)  # _BodyLimit has bounded it.
        form = {
            name: values[0]
            for name, values in parse_qs(
                body.decode("utf-8", "replace"), keep_blank_values=True
            ).items()
        }
        refusal = self._check(form)
        if refusal is not None:
            await refusal(scope, receive, send)
            return

        recorder = StatusRecorder(send)
        marker = _IN_TOKEN_REQUEST.set(True)
        try:
            await self._app(scope, replay(body, receive), recorder)
        except RefreshInFlight:
            if recorder.status:
                raise
            await oauth_error(
                503,
                "temporarily_unavailable",
                "A refresh of this refresh token is in progress; retry shortly",
                {"Retry-After": str(RefreshInFlight.retry_after)},
            )(scope, receive, send)
        finally:
            _IN_TOKEN_REQUEST.reset(marker)

    def _check(self, form: dict[str, str]) -> Any:
        grant_type = form.get("grant_type")
        if grant_type == "authorization_code":
            verifier = form.get("code_verifier")
            if verifier is not None and not _CODE_VERIFIER.fullmatch(verifier):
                return oauth_error(
                    400,
                    "invalid_request",
                    "code_verifier must be 43 to 128 unreserved characters "
                    "(RFC 7636 section 4.1)",
                )
        if grant_type in ("authorization_code", "refresh_token"):
            resource = form.get("resource")
            server = self._provider._resource_url
            if (
                resource is not None
                and server is not None
                and not _same_resource(resource, str(server))
            ):
                logger.warning("Refused a token request for another resource")
                return oauth_error(
                    400, "invalid_target", "Resource does not match this server"
                )
        return None


def _canonical_resource(url: str) -> tuple[str, str, int | None, str] | None:
    """The parts of a resource URL that identify it, compared case-insensitively
    where RFC 3986 says so (scheme and host) and without a default port, a
    trailing slash, a query or a fragment -- FastMCP ignores the query at the
    authorization endpoint too. ``None`` for anything that is no plain URL."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname or "@" in parts.netloc:
        return None
    scheme = parts.scheme.lower()
    if port == {"https": 443, "http": 80}.get(scheme):
        port = None
    return scheme, parts.hostname.lower(), port, parts.path.rstrip("/")


def _same_resource(requested: str, server: str) -> bool:
    """Whether ``requested`` names this server's resource.

    FastMCP refuses an authorization request for any other resource than the
    server, so a token request that names the server names the resource of
    its authorization request too.
    """
    canonical = _canonical_resource(requested)
    return canonical is not None and canonical == _canonical_resource(server)


class _AuthorizeGuard:
    """Limit the authorizations one client starts from one address."""

    def __init__(self, app: ASGIApp, counter: FixedWindowCounter, limit: int):
        self._app = app
        self._counter = counter
        self._limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._limit:
            await self._app(scope, receive, send)
            return
        params = parse_qs(scope.get("query_string", b"").decode("latin-1"))
        if scope.get("method") == "POST":
            # The SDK reads a POSTed authorization request from the form.
            body = await read_body(receive, None)  # _BodyLimit has bounded it.
            receive = replay(body, receive)
            params = parse_qs(body.decode("utf-8", "replace"))
        client_id = (params.get("client_id") or [""])[0]
        key = f"authorize:{digest(client_id)}:{source_key(scope)}"
        retry_after = await self._counter.retry_after([(key, self._limit)])
        if retry_after is not None:
            logger.warning(
                "Refused an authorization request: OAUTH_MAX_PENDING_AUTHORIZATIONS "
                "used up%s",
                proxy_hint(scope),
            )
            await too_many(retry_after, "pending authorizations")(scope, receive, send)
            return
        recorder = StatusRecorder(send)
        await self._app(scope, receive, recorder)
        if 0 < recorder.status < 400:
            await self._counter.record([key])


class _PublicClientRevocation:
    """Let a public client revoke with its ``client_id`` alone.

    The SDK's ``RevocationRequest`` declares ``client_secret`` without a
    default, so a request without one fails validation, although the client
    authenticator ignores the secret of a client whose method is ``none``.
    An empty one is added where it is missing.
    """

    def __init__(self, app: ASGIApp):
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self._app(scope, receive, send)
            return
        body = await read_body(receive, None)  # _BodyLimit has bounded it.
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        if "client_secret" not in form:
            body += b"&client_secret=" if body else b"client_secret="
            scope = {
                **scope,
                "headers": [
                    (name, value)
                    for name, value in scope.get("headers", [])
                    if name != b"content-length"
                ]
                + [(b"content-length", str(len(body)).encode())],
            }
        await self._app(scope, replay(body, receive), send)


class _PublicRevocation:
    """Advertise that ``/revoke`` takes public clients, which send no secret.

    The SDK advertises ``client_secret_post`` and ``client_secret_basic``
    for the revocation endpoint, but the proxy issues no client secrets: its
    clients authenticate there with their ``client_id`` alone.
    """

    def __init__(self, app: ASGIApp):
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        start: Message | None = None
        chunks: list[bytes] = []

        async def buffer(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
                if message.get("more_body", False):
                    return
                await send_rewritten()
                return
            await send(message)

        async def send_rewritten() -> None:
            assert start is not None
            body = b"".join(chunks)
            if start["status"] == 200:
                body = _rewrite_metadata(body)
            headers = [
                (name, value)
                for name, value in start.get("headers", [])
                if name.lower() != b"content-length"
            ]
            headers.append((b"content-length", str(len(body)).encode()))
            await send({**start, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        await self._app(scope, receive, buffer)


def _rewrite_metadata(body: bytes) -> bytes:
    try:
        metadata = json.loads(body)
    except ValueError:
        return body
    if not isinstance(metadata, dict) or "revocation_endpoint" not in metadata:
        return body
    metadata["revocation_endpoint_auth_methods_supported"] = ["none"]
    return json.dumps(metadata).encode()
