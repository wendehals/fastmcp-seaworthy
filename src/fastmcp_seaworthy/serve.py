"""Serve one FastMCP server under several public hostnames, each its own OAuth identity.

:func:`build_host_router` builds one streamable-HTTP app per public base URL,
each with the auth provider the caller builds for that URL, behind a
:class:`~fastmcp_seaworthy.host_router.HostRouter`. :func:`serve_http` runs
that router under uvicorn the way ``FastMCP.run_http_async`` runs a single app,
and owns the lifecycle of an external OAuth state store.

The single-hostname case runs the same way with one child app, so a deployment
that adds a hostname later changes configuration, not code paths.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

import fastmcp
import uvicorn
from fastmcp.server.http import create_streamable_http_app
from fastmcp.utilities.logging import temporary_log_level

from .host_router import HostRouter, _TrustedProxies, check_distinct_hosts
from .settings import SettingsError, Violations

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from fastmcp.server.auth.auth import AuthProvider
    from fastmcp.server.http import HostOriginProtection
    from starlette.middleware import Middleware
    from starlette.types import ASGIApp, Receive, Scope, Send

    from .storage import ClientStorage

logger = logging.getLogger(__name__)

AuthFactory = Callable[[str], "AuthProvider | None"]
"""Builds the auth provider that advertises the given public base URL.

Called once per base URL, because a provider bakes its ``base_url`` in at
construction and advertises it everywhere -- resource metadata,
authorization-server metadata, the IdP ``redirect_uri``, minted token claims.
Returning ``None`` serves that hostname unauthenticated.
"""


DEFAULT_MAX_REQUEST_BODY_BYTES = 1024 * 1024
"""``MAX_REQUEST_BODY_BYTES`` when unset: 1 MiB, a quarter of the MCP SDK's own
default. A tool call's arguments are JSON a model wrote, which stays far
below it; a server whose tools take larger inputs raises it."""

DEFAULT_SHUTDOWN_DRAIN_SECONDS = 25.0
"""``SHUTDOWN_DRAIN_SECONDS`` when unset: it leaves five of the 30 seconds
Kubernetes waits by default before it kills a pod."""


def _is_loopback(hostname: str) -> bool:
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _check_base_url(position: int, entry: str) -> str:
    """Refuse a ``BASE_URLS`` entry a server should not be published under.

    Returns the entry's hostname. The violation names the entry's position,
    never the entry, which may carry a password.
    """

    def refused(what: str) -> SettingsError:
        return SettingsError.of("BASE_URLS", f"entry {position} {what}")

    try:
        parts = urlsplit(entry)
        hostname = parts.hostname
        _ = parts.port  # raises for a port that is not a number
    except ValueError:
        raise refused("is not a URL") from None
    if not parts.scheme or not hostname:
        raise refused("must be an absolute URL with a hostname, such as https://host")
    if "@" in parts.netloc:
        raise refused("must not carry a user name or password")
    hostname = hostname.lower()
    if parts.scheme != "https" and not (
        parts.scheme == "http" and _is_loopback(hostname)
    ):
        raise refused(
            "must be an https:// URL; http:// is accepted for localhost, "
            "127.0.0.0/8 and ::1 only"
        )
    if parts.query or parts.fragment or entry.endswith(("?", "#")):
        raise refused("must not carry a query or fragment")
    return hostname


def _parse_seconds(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if not raw:
        return default
    try:
        seconds = float(raw.strip())
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds):
        raise SettingsError.of(name, "must be a number of seconds", raw)
    return seconds


@dataclass(frozen=True)
class ServingSettings:
    """Where the server is published and how it takes requests and shuts down.

    Read the values with :meth:`from_env` and hand them to :func:`serve_http`::

        serving = ServingSettings.from_env()
        await serve_http(
            server,
            serving.base_urls or ["http://localhost:8000"],
            auth_for,
            max_request_body_size=serving.max_request_body_bytes,
        )

    Attributes:
        base_urls: The public base URLs, canonical first. Empty when unset:
            what the server is served under then is the caller's decision, a
            local-development default for instance; :func:`serve_http` itself
            refuses an empty list. Each entry is an absolute URL with a
            hostname and without user name, password, query or fragment; its
            scheme is ``https``, or ``http`` for ``localhost``, an address in
            ``127.0.0.0/8`` or ``::1``; no two entries share a hostname.
        max_request_body_bytes: Largest request body the MCP endpoint accepts,
            for ``serve_http(max_request_body_size=...)``. ``None``, which only
            direct construction yields, keeps FastMCP's default.
        shutdown_delay_seconds: How long the server keeps accepting requests
            after a termination signal before it closes its listener.
        shutdown_drain_seconds: How long requests in flight get to finish
            once the listener is closed.

    Raises:
        SettingsError: From construction, a ``ValueError`` naming every
            violation, each broken base URL by its position.
    """

    base_urls: tuple[str, ...] = ()
    max_request_body_bytes: int | None = DEFAULT_MAX_REQUEST_BODY_BYTES
    shutdown_delay_seconds: float = 0.0
    shutdown_drain_seconds: float = DEFAULT_SHUTDOWN_DRAIN_SECONDS

    def __post_init__(self) -> None:
        # A list would make the frozen dataclass unhashable and mutable from
        # outside; normalize it here rather than reject it.
        object.__setattr__(self, "base_urls", tuple(self.base_urls))
        found = Violations()
        first_with: dict[str, int] = {}
        for position, entry in enumerate(self.base_urls, start=1):
            with found.collect():
                hostname = _check_base_url(position, entry)
                if hostname in first_with:
                    found.add(
                        "BASE_URLS",
                        f"entries {first_with[hostname]} and {position} share a "
                        "hostname; the Host header cannot distinguish them",
                    )
                first_with.setdefault(hostname, position)
        limit = self.max_request_body_bytes
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1
        ):
            found.add(
                "MAX_REQUEST_BODY_BYTES",
                "must be a whole number of 1 or more",
                str(limit),
            )
        for name, seconds, low_is_valid in (
            ("SHUTDOWN_DELAY_SECONDS", self.shutdown_delay_seconds, True),
            ("SHUTDOWN_DRAIN_SECONDS", self.shutdown_drain_seconds, False),
        ):
            valid = (
                not isinstance(seconds, bool)
                and isinstance(seconds, (int, float))
                and math.isfinite(seconds)
                and (seconds >= 0 if low_is_valid else seconds > 0)
            )
            if not valid:
                rule = "0 or more" if low_is_valid else "above 0"
                found.add(name, f"must be a number of seconds, {rule}", str(seconds))
        found.raise_if_any()

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ServingSettings:
        """Read the settings from the environment, the same way in every consumer.

        ============================  ==========================================
        Variable                      Attribute (default)
        ============================  ==========================================
        ``BASE_URLS``                 ``base_urls`` (empty)
        ``MAX_REQUEST_BODY_BYTES``    ``max_request_body_bytes`` (1048576)
        ``SHUTDOWN_DELAY_SECONDS``    ``shutdown_delay_seconds`` (0)
        ``SHUTDOWN_DRAIN_SECONDS``    ``shutdown_drain_seconds`` (25)
        ============================  ==========================================

        ``BASE_URLS`` is a comma-separated list; blank entries are dropped, so
        a trailing comma or a line continuation does no harm. Empty values
        count as unset.

        Args:
            environ: Where to read from. Defaults to ``os.environ``.

        Raises:
            SettingsError: A ``ValueError`` naming every violation, not only
                the first.
        """
        env = os.environ if environ is None else environ
        found = Violations()
        # A value that cannot be parsed leaves the default in place, so the
        # other values are still checked.
        values: dict[str, Any] = {
            "base_urls": tuple(
                entry
                for entry in (
                    raw.strip() for raw in (env.get("BASE_URLS") or "").split(",")
                )
                if entry
            )
        }
        raw_limit = env.get("MAX_REQUEST_BODY_BYTES")
        if raw_limit:
            try:
                values["max_request_body_bytes"] = int(raw_limit.strip())
            except ValueError:
                found.add(
                    "MAX_REQUEST_BODY_BYTES",
                    "must be a whole number of 1 or more",
                    raw_limit,
                )
        for attribute, variable in (
            ("shutdown_delay_seconds", "SHUTDOWN_DELAY_SECONDS"),
            ("shutdown_drain_seconds", "SHUTDOWN_DRAIN_SECONDS"),
        ):
            with found.collect():
                values[attribute] = _parse_seconds(
                    env, variable, getattr(cls, attribute)
                )
        return found.finish(lambda: cls(**values))


AppWrapper = Callable[["ASGIApp"], "ASGIApp"]
"""Wraps the host router in a layer of the caller's, for ``wrap_app``.

Called once with the router; returns the app that receives every ``http`` and
``websocket`` scope in its place.
"""


class _OuterApp:
    """The served app when the caller wraps the router in a layer of its own.

    ``http`` and ``websocket`` scopes go to the wrapped app, ``lifespan`` to
    the router itself. The children's session managers start in the router's
    lifespan, so a wrapper that forgot to hand lifespan events on would serve
    an app in which no MCP request can succeed; keeping lifespan out of the
    wrapper's hands rules that out.
    """

    def __init__(self, router: ASGIApp, wrapped: ASGIApp) -> None:
        self._router = router
        self._wrapped = wrapped

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._router(scope, receive, send)
        else:
            await self._wrapped(scope, receive, send)


def _wrapped(router: ASGIApp, wrap_app: AppWrapper | None) -> ASGIApp:
    """The app to serve: ``router`` itself, or the caller's layer around it."""
    if wrap_app is None:
        return router
    return _OuterApp(router, wrap_app(router))


def _check_max_request_body_size(value: object) -> None:
    """Refuse a body limit that is not a positive whole number."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(
            "max_request_body_size must be a whole number of 1 or more, or None "
            f"for FastMCP's default -- got {value!r}"
        )


def build_host_router(
    server: FastMCP,
    base_urls: Sequence[str],
    auth_for: AuthFactory,
    /,
    *,
    path: str | None = None,
    json_response: bool | None = None,
    stateless_http: bool | None = None,
    middleware: list[Middleware] | None = None,
    host_origin_protection: HostOriginProtection | None = None,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    session_idle_timeout: float | Literal["auto"] | None = None,
    max_request_body_size: int | None = None,
    trusted_proxies: str | Sequence[str] | None = None,
    strict_hosts: bool = False,
) -> HostRouter:
    """Build one streamable-HTTP app per base URL over ``server``, routed on ``Host``.

    The tool catalog and the server lifespan stay shared: this duplicates the
    front door, not the backend. The first base URL is canonical -- it answers
    requests with no or an unknown ``Host``, such as health probes addressing
    the pod IP, unless ``strict_hosts`` refuses those.

    Construct ``server`` without ``auth=``: auth is supplied per app here, and a
    server never served through its own ``http_app()`` cannot be reached
    unauthenticated by accident.

    Args:
        server: The FastMCP server backing every identity.
        base_urls: Every public base URL to serve under, canonical first.
        auth_for: Builds the auth provider for one base URL.
        path: Path the MCP endpoint is mounted at, shared by every identity.
            Defaults to FastMCP's setting.
        json_response: Use JSON rather than SSE responses. Defaults to
            FastMCP's setting.
        stateless_http: Create a new transport per request. Defaults to
            FastMCP's setting. With sessions enabled each identity keeps its own
            session store, since each has its own app -- a session opened
            against one hostname is not resumable against another. That is the
            intended boundary: they are separate OAuth resources.
        middleware: ASGI middleware applied to every identity's app. Starlette
            instantiates these per app, so one list is safe to share.
        host_origin_protection: FastMCP's DNS-rebinding guard. Defaults to
            FastMCP's ``http_host_origin_protection`` setting, and to off when
            that is unset too, as ``http_app`` does. ``FastMCP.run`` (4.2.9
            and later) instead turns an unset guard to ``"auto"`` for a
            loopback bind, which here would refuse every public hostname not
            in ``allowed_hosts``; for a server bound to ``127.0.0.1``, enable
            it explicitly. When enabled, ``allowed_hosts`` must list every
            public hostname, since one list applies to every identity's app.
        allowed_hosts: Defaults to FastMCP's ``http_allowed_hosts`` setting.
        allowed_origins: Defaults to FastMCP's ``http_allowed_origins`` setting.
        session_idle_timeout: Defaults to FastMCP's
            ``http_session_idle_timeout`` setting.
        max_request_body_size: Largest request body, in bytes, the MCP
            endpoint accepts; a larger one gets ``413`` before the transport
            reads the rest of it. One value for every hostname's endpoint.
            ``None`` keeps FastMCP's default (the MCP SDK's 4 MiB); ``0`` is
            refused rather than read as "no limit". Not to be confused with
            :attr:`OAuthHardening.max_request_body_bytes
            <fastmcp_seaworthy.hardening.OAuthHardening.max_request_body_bytes>`
            (``OAUTH_MAX_REQUEST_BODY_BYTES``), which limits the OAuth routes
            and nothing else.
        trusted_proxies: The reverse proxies whose ``X-Forwarded-Host``,
            ``X-Forwarded-For`` and ``X-Forwarded-Proto`` the router acts on;
            see :class:`~fastmcp_seaworthy.host_router.HostRouter`. A caller
            that runs the router under its own uvicorn turns uvicorn's proxy
            handling off (``proxy_headers=False``).
        strict_hosts: Answer ``421`` to a request for a hostname that is none
            of the base URLs', or without one, instead of serving it from the
            canonical identity; see
            :class:`~fastmcp_seaworthy.host_router.HostRouter`.

    Raises:
        ValueError: If ``base_urls`` is empty, an entry has no hostname, two
            entries share one, ``max_request_body_size`` is not a whole
            number of 1 or more, or a ``trusted_proxies`` entry is not an
            address, a network or ``*``.
    """
    if not base_urls:
        raise ValueError("build_host_router requires at least one base URL")
    _check_max_request_body_size(max_request_body_size)
    if trusted_proxies is not None:
        _TrustedProxies(trusted_proxies)  # refused before any provider is built
    check_distinct_hosts(base_urls)
    mcp_path = path if path is not None else fastmcp.settings.streamable_http_path
    apps = {
        base_url: create_streamable_http_app(
            server=server,
            streamable_http_path=mcp_path,
            auth=auth_for(base_url),
            json_response=(
                json_response
                if json_response is not None
                else fastmcp.settings.json_response
            ),
            stateless_http=(
                stateless_http
                if stateless_http is not None
                else fastmcp.settings.stateless_http
            ),
            debug=fastmcp.settings.debug,
            middleware=middleware,
            host_origin_protection=(
                host_origin_protection
                if host_origin_protection is not None
                # FastMCP 4.2.9 made the setting optional, None meaning off,
                # and resolves it with ``or False`` in http_app as well.
                else fastmcp.settings.http_host_origin_protection or False
            ),
            allowed_hosts=(
                allowed_hosts
                if allowed_hosts is not None
                else fastmcp.settings.http_allowed_hosts
            ),
            allowed_origins=(
                allowed_origins
                if allowed_origins is not None
                else fastmcp.settings.http_allowed_origins
            ),
            session_idle_timeout=(
                session_idle_timeout
                if session_idle_timeout is not None
                else fastmcp.settings.http_session_idle_timeout
            ),
            max_request_body_size=max_request_body_size,
        )
        for base_url in base_urls
    }
    return HostRouter(
        apps,
        canonical_base_url=base_urls[0],
        trusted_proxies=trusted_proxies,
        strict_hosts=strict_hosts,
    )


async def serve_http(
    server: FastMCP,
    base_urls: Sequence[str],
    auth_for: AuthFactory,
    /,
    *,
    client_storage: ClientStorage | None = None,
    show_banner: bool = True,
    host: str | None = None,
    port: int | None = None,
    log_level: str | None = None,
    path: str | None = None,
    uvicorn_config: dict[str, Any] | None = None,
    json_response: bool | None = None,
    stateless_http: bool | None = None,
    stateless: bool | None = None,
    middleware: list[Middleware] | None = None,
    host_origin_protection: HostOriginProtection | None = None,
    allowed_hosts: Sequence[str] | None = None,
    allowed_origins: Sequence[str] | None = None,
    session_idle_timeout: float | Literal["auto"] | None = None,
    max_request_body_size: int | None = None,
    trusted_proxies: str | Sequence[str] | None = None,
    strict_hosts: bool = False,
    wrap_app: AppWrapper | None = None,
) -> None:
    """Serve ``server`` under every base URL until uvicorn stops.

    Mirrors ``FastMCP.run_http_async`` -- same settings fallbacks, same uvicorn
    configuration, same keyword surface -- but serves the router from
    :func:`build_host_router` instead of a single app. The keywords are spelled
    out rather than forwarded so that this function, not uvicorn, decides what a
    caller may set: anything unrecognized fails at startup instead of being
    silently dropped. ``server``, ``base_urls`` and ``auth_for`` are
    positional-only so a caller's ``**kwargs`` cannot shadow them.

    Args:
        server: The FastMCP server backing every identity.
        base_urls: Every public base URL to serve under, canonical first.
        auth_for: Builds the auth provider for one base URL. To share an
            external OAuth state store between the hostnames, close over
            ``client_storage`` and pass
            ``settings.provider_kwargs(client_storage)`` to every provider.
        client_storage: The store from
            :func:`~fastmcp_seaworthy.storage.build_client_storage`, if any.
            Opened before any provider is built, so a backend the server cannot
            reach fails at startup rather than at the first sign-in, and closed
            once uvicorn stops.
        show_banner: Whether to display FastMCP's startup banner.
        host: Bind address. Defaults to FastMCP's setting.
        port: Bind port. Defaults to FastMCP's setting.
        log_level: Log level for the duration of the run.
        path: See :func:`build_host_router`.
        uvicorn_config: Extra uvicorn ``Config`` kwargs, merged over the
            defaults. Note that ``lifespan="off"`` would stop every child app's
            session manager from ever starting. ``proxy_headers`` and
            ``forwarded_allow_ips`` cannot be combined with
            ``trusted_proxies``.
        json_response: See :func:`build_host_router`.
        stateless_http: See :func:`build_host_router`.
        stateless: Alias for ``stateless_http``, matching FastMCP's CLI.
        middleware: See :func:`build_host_router`.
        host_origin_protection: See :func:`build_host_router`.
        allowed_hosts: See :func:`build_host_router`.
        allowed_origins: See :func:`build_host_router`.
        session_idle_timeout: See :func:`build_host_router`.
        max_request_body_size: See :func:`build_host_router`.
        trusted_proxies: The reverse proxies in front of the server: IP
            addresses, networks (``10.0.0.0/8``, ``fd00::/8``) or ``*``, as a
            sequence or one comma-separated string. Behind an ingress the
            hostname a client used arrives in ``X-Forwarded-Host``, which
            uvicorn's own proxy handling (``FORWARDED_ALLOW_IPS``) ignores,
            so every request would land on the canonical identity. With this
            keyword the router judges the peer the connection comes from: for
            one on the list it routes on the last ``X-Forwarded-Host`` entry,
            hands that host to FastMCP's Host/Origin guard, and applies
            ``X-Forwarded-For`` and ``X-Forwarded-Proto`` as uvicorn would;
            for any other peer it acts on none of them. uvicorn's own proxy
            handling is turned off, since it runs before the router and
            replaces the peer's address. ``None`` leaves everything as
            uvicorn's defaults have it.
        strict_hosts: Publish the server under its base URLs' hostnames only:
            a request for any other hostname, or without one, gets ``421``
            from the router instead of the canonical identity. That covers
            ``localhost`` and the server's own address, which FastMCP's
            Host/Origin guard always admits. With a trusted proxy, the
            forwarded host is the one judged. Health probes addressing the
            pod IP then need their routes in ``wrap_app``, in front of the
            router. Off by default.
        wrap_app: Puts a layer of the caller's in front of host routing:
            called once with the router, it returns the ASGI app that is
            served in its place. That app receives every ``http`` and
            ``websocket`` scope before the router and before FastMCP's
            Host/Origin guard, including the requests they reject -- the place
            for health routes that must answer whatever ``Host`` a probe
            sends, and for a correlation ID or an access log that covers
            every request. ``middleware`` cannot do that: it runs inside each
            hostname's app, behind both. The wrapper never receives a
            ``lifespan`` scope: lifespan events go to the router directly, so
            the children start whatever the wrapper does with them.

    Raises:
        ValueError: For an argument :func:`build_host_router` refuses, or for
            ``trusted_proxies`` together with ``proxy_headers`` or
            ``forwarded_allow_ips`` in ``uvicorn_config`` -- two places
            deciding whom to trust is a mistake -- before the store is opened
            and before uvicorn starts.
    """
    from fastmcp.utilities.cli import log_server_banner

    _check_max_request_body_size(max_request_body_size)
    if trusted_proxies is not None:
        _TrustedProxies(trusted_proxies)
        conflicting = sorted(
            {"proxy_headers", "forwarded_allow_ips"} & set(uvicorn_config or {})
        )
        if conflicting:
            raise ValueError(
                f"trusted_proxies cannot be combined with {', '.join(conflicting)} "
                "in uvicorn_config: the host router decides which proxy to "
                "trust, and uvicorn's own proxy handling is turned off"
            )

    if stateless is not None and stateless_http is None:
        stateless_http = stateless

    host = host if host is not None else fastmcp.settings.host
    port = port if port is not None else fastmcp.settings.port
    mcp_path = path if path is not None else fastmcp.settings.streamable_http_path
    resolved_log_level = (
        log_level if log_level is not None else fastmcp.settings.log_level
    ).lower()

    # One store for every hostname, opened before any provider. The providers of
    # different hostnames are separate OAuth identities but one server: a second
    # store per hostname would split one deployment's state, and a backend
    # connection per hostname would multiply its clients for nothing. FastMCP's
    # default file store is shared the same way -- its directory depends only on
    # the signing key.
    if client_storage is not None:
        await client_storage.open()
    try:
        router = build_host_router(
            server,
            base_urls,
            auth_for,
            path=mcp_path,
            json_response=json_response,
            stateless_http=stateless_http,
            middleware=middleware,
            host_origin_protection=host_origin_protection,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            session_idle_timeout=session_idle_timeout,
            max_request_body_size=max_request_body_size,
            trusted_proxies=trusted_proxies,
            strict_hosts=strict_hosts,
        )
        app = _wrapped(router, wrap_app)

        if show_banner:
            log_server_banner(server=server)

        config_kwargs: dict[str, Any] = {
            "timeout_graceful_shutdown": 2,
            "lifespan": "on",
            "ws": "websockets-sansio",
        }
        config_kwargs.update(uvicorn_config or {})
        if trusted_proxies is not None:
            # uvicorn's middleware is the outermost layer: it would replace
            # the peer's address with the forwarded one before the router
            # can judge the peer.
            config_kwargs["proxy_headers"] = False
        if "log_config" not in config_kwargs and "log_level" not in config_kwargs:
            config_kwargs["log_level"] = resolved_log_level

        with temporary_log_level(log_level):
            # Private on purpose, and why fastmcp is capped below 5: the public
            # per-app lifespans each enter this same manager through their
            # session manager, so they share one server lifespan only because it
            # is reference-counted -- a property no public API promises. Holding
            # it open here, as run_http_async does, keeps the server lifespan
            # running from before the first child starts until after the last
            # one stops. Switch to the public server.lifespan_context() once a
            # fastmcp release ships it (PrefectHQ/fastmcp#5648, PR #6447).
            async with server._lifespan_manager():
                for base_url in base_urls:
                    logger.info(
                        "Serving MCP server at %s%s", base_url.rstrip("/"), mcp_path
                    )
                uvicorn_server = uvicorn.Server(
                    uvicorn.Config(app, host=host, port=port, **config_kwargs)
                )
                await uvicorn_server.serve()
    finally:
        if client_storage is not None:
            await client_storage.close()
