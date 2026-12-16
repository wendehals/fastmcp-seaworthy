"""Serve one FastMCP server under several public hostnames, each its own OAuth identity.

:func:`build_host_router` builds one streamable-HTTP app per public base URL,
each with the auth provider the caller builds for that URL, behind a
:class:`~fastmcp_seaworthy.host_router.HostRouter`. :func:`serve_http` runs
that router under uvicorn the way ``FastMCP.run_http_async`` runs a single app,
and owns the lifecycle of an external OAuth state store.

:func:`build_app` builds exactly the app :func:`serve_http` serves, and
:func:`running_app` runs it in-process, without uvicorn and without a network
port, so a test can send requests through the same layers a deployment has.

The single-hostname case runs the same way with one child app, so a deployment
that adds a hostname later changes configuration, not code paths.
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import logging
import math
import os
import socket
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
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
    from types import FrameType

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
            shutdown_delay=serving.shutdown_delay_seconds,
            drain_timeout=serving.shutdown_drain_seconds,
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
            after a termination signal before it closes its listener, for
            ``serve_http(shutdown_delay=...)``.
        shutdown_drain_seconds: How long requests in flight get to finish
            once the listener is closed, for ``serve_http(drain_timeout=...)``.
            The default here, 25 seconds, is the one for a deployment;
            ``serve_http`` itself keeps 2 seconds when given none.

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


ShutdownCallback = Callable[[int], "Awaitable[None] | None"]
"""Called with the signal number when the first termination signal arrives.

May be a plain function or return an awaitable, which is awaited before the
shutdown delay starts. It must return promptly: nothing bounds the wait, so
the shutdown goes no further until it has returned -- or a second signal
forces the end.
"""

StartedCallback = Callable[[Sequence[tuple[str, int]]], "Awaitable[None] | None"]
"""Called once the server is serving, with the addresses it listens on.

Each address is a ``(host, port)`` pair as the bound socket reports it: port
``0`` resolved to the port the system chose, an IPv6 host without brackets.
May be a plain function or return an awaitable, which is awaited before
uvicorn's main loop starts. It must return promptly: nothing bounds the wait
but a second termination signal.
"""

DEFAULT_DRAIN_TIMEOUT = 2.0
"""Seconds requests in flight get to finish when ``drain_timeout`` is unset:
what ``FastMCP.run_http_async`` gives them."""


@dataclass(frozen=True)
class ServeOutcome:
    """How :func:`serve_http` came to an end.

    Attributes:
        signal: The first termination signal received, ``None`` if uvicorn
            stopped for another reason.
        cancelled_requests: Requests that were still running when serving
            ended and were cancelled: at the end of the drain period, or by a
            second signal. An event stream a client merely holds open is
            ended when the listener closes and is not counted -- by
            sse-starlette, from 3.2 on; with an older one it lasts the whole
            drain period and is counted here.
        forced: A second signal ended serving during the shutdown delay or
            the drain period, or ended the wait for ``on_shutdown_requested``.
            A caller usually maps this to a failure exit status.
        started: Serving began: the app's lifespan had started and the
            listener was bound -- the point where ``on_started`` is called --
            before any termination signal arrived. ``False`` when a first
            signal came before that point, so the run ended without serving,
            and when a uvicorn release that returns instead of exiting on a
            failed lifespan stopped that way. Defaults to ``True``, so an
            outcome built or compared without it still describes a server
            that served.
    """

    signal: int | None = None
    cancelled_requests: int = 0
    forced: bool = False
    started: bool = True


class _Server(uvicorn.Server):
    """uvicorn's server with the shutdown sequence :func:`serve_http` documents.

    uvicorn closes its listener on the first signal and ends at once on a
    second ``SIGINT`` only. Here the first signal, whichever it is, calls
    ``on_shutdown_requested`` and keeps serving for ``shutdown_delay`` seconds
    before uvicorn's own shutdown starts, and any second signal forces the
    end.

    ``on_started`` is called at the end of uvicorn's startup, once the app's
    lifespan has started and the listener is bound; uvicorn leaves its
    startup without setting ``started`` when either fails.

    A first signal that arrives before ``started`` is set aborts the start
    instead: no delay, no ``on_started``, and ``serving_began`` stays
    ``False``. Before uvicorn's startup has begun, the startup is skipped --
    no lifespan, no bind. During it, uvicorn's startup runs to its end, since
    nothing public stops it between the lifespan and the bind; the listener
    is then closed before uvicorn's main loop, which is skipped, and uvicorn's
    shutdown stops the lifespan. The first signal does not set
    ``should_exit`` while uvicorn's startup runs: up to 0.40 at least,
    uvicorn returns at once when it finds it set after its startup, without
    closing the listener or stopping the lifespan.

    The signals are not raised again once serving has ended, as uvicorn does
    with the ones it captured: ``serve_http`` returns a :class:`ServeOutcome`
    and its caller decides how the process exits.
    """

    def __init__(
        self,
        config: uvicorn.Config,
        *,
        on_shutdown_requested: ShutdownCallback | None = None,
        on_started: StartedCallback | None = None,
        shutdown_delay: float = 0.0,
    ) -> None:
        super().__init__(config)
        self.signal: int | None = None
        self.forced = False
        self._on_shutdown_requested = on_shutdown_requested
        self._on_started = on_started
        self._shutdown_delay = shutdown_delay
        self.serving_began = False
        # A first signal came before ``started`` was set.
        self._start_aborted = False
        # Set once on_shutdown_requested has returned, or a second signal
        # ended the wait for it.
        self._requested = asyncio.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closing: asyncio.Task[None] | None = None
        self._forcing: asyncio.Task[None] | None = None
        self._starting: asyncio.Future[None] | None = None

    async def serve(self, sockets: list[socket.socket] | None = None) -> None:
        self._loop = asyncio.get_running_loop()
        try:
            await super().serve(sockets)
        finally:
            for task in (self._closing, self._forcing, self._starting):
                if task is not None and not task.done():
                    task.cancel()

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        if self._start_aborted:
            # Nothing has started yet, so nothing is started at all. With
            # ``should_exit`` set and ``started`` not, uvicorn skips its main
            # loop and its shutdown.
            await self._requested.wait()
            self.should_exit = True
            return
        # When the lifespan or the bind fails, uvicorn returns from here or
        # calls sys.exit() -- which, depends on its version -- but never sets
        # ``started``: only a server that serves gets the callback.
        await super().startup(sockets)
        if self._start_aborted:
            # The signal came during the startup. Stop listening before
            # anything else, then wait for on_shutdown_requested; main_loop
            # returns at once and uvicorn's shutdown stops the lifespan.
            if self.started:
                for server in self.servers:
                    server.close()
            await self._requested.wait()
            return
        if self.started:
            self.serving_began = True
            if self._on_started is not None:
                await self._notify_started(self._on_started)

    async def main_loop(self) -> None:
        if self._start_aborted:
            self.should_exit = True
            return
        await super().main_loop()

    def _addresses(self) -> tuple[tuple[str, int], ...]:
        """The ``(host, port)`` of every TCP listener, as bound.

        A Unix-domain listener (``uds`` or ``fd`` in uvicorn's config) has
        no host and port and is left out.
        """
        addresses: list[tuple[str, int]] = []
        for server in self.servers:
            for sock in server.sockets:
                if sock.family in (socket.AF_INET, socket.AF_INET6):
                    # IPv6 adds flow info and scope ID after host and port.
                    host, port = sock.getsockname()[:2]
                    addresses.append((host, port))
        return tuple(addresses)

    async def _notify_started(self, on_started: StartedCallback) -> None:
        try:
            result = on_started(self._addresses())
            if inspect.isawaitable(result):
                # A task of its own, so that a second signal can end the wait.
                starting = self._starting = asyncio.ensure_future(result)
                try:
                    await asyncio.wait({starting})
                finally:
                    starting.cancel()
                if not starting.cancelled():
                    starting.result()
        except Exception:
            logger.exception("on_started failed; serving goes on regardless")

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        # Runs as a signal handler: it only sets flags and hands the rest to
        # the event loop, which the call below also wakes up.
        if self.signal is None and self._loop is not None:
            self.signal = sig
            self._start_aborted = not self.started
            self._loop.call_soon_threadsafe(self._begin_closing)
            return
        # A second signal: no more waiting, for the delay or for requests.
        self.forced = self.signal is not None
        if self.signal is None:
            self.signal = sig
        self.force_exit = True
        self.should_exit = True
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._begin_forcing)

    def _begin_forcing(self) -> None:
        self._requested.set()
        if self._starting is not None:
            self._starting.cancel()
        if self._forcing is None:
            self._forcing = asyncio.ensure_future(self._abort_connections())

    async def _abort_connections(self) -> None:
        """Drop the connections still open, so a forced end does not wait.

        uvicorn's forced exit skips waiting for requests, but then waits for
        its listeners to close, which on Python 3.12 and later lasts until
        every connection is gone -- as long as a client cares to keep one.

        Repeated until serving has ended: during the shutdown delay the
        listeners stay open until uvicorn notices the forced exit, and a
        connection accepted in between would be waited for all the same.
        """
        while True:
            for connection in list(self.server_state.connections):
                transport = getattr(connection, "transport", None)
                if transport is not None:
                    transport.abort()
            await asyncio.sleep(0.01)

    def _begin_closing(self) -> None:
        self._closing = asyncio.ensure_future(self._close_after_delay())

    async def _close_after_delay(self) -> None:
        assert self.signal is not None
        if self._on_shutdown_requested is not None:
            try:
                result = self._on_shutdown_requested(self.signal)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception(
                    "on_shutdown_requested failed; the shutdown goes on regardless"
                )
        self._requested.set()
        if self._start_aborted:
            # Nothing to delay: serving never began, and startup() ends it.
            return
        if self._shutdown_delay > 0 and not self.should_exit:
            await asyncio.sleep(self._shutdown_delay)
        self.should_exit = True


class _RequestCounter:
    """Counts the requests that end by cancellation while the server closes.

    The outermost layer of what uvicorn serves. uvicorn says how many tasks
    it cancels at the end of the drain period only in a log line; this keeps
    the number, and the tasks still running when serving ends at once.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.running: set[asyncio.Task[Any]] = set()
        self.cancelled = 0
        self.closing: Callable[[], bool] = lambda: False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        task = asyncio.current_task()
        if scope["type"] == "lifespan" or task is None:
            await self.app(scope, receive, send)
            return
        self.running.add(task)
        try:
            await self.app(scope, receive, send)
        except asyncio.CancelledError:
            if self.closing():
                self.cancelled += 1
            raise
        finally:
            self.running.discard(task)

    async def cancel_running(self) -> int:
        """Cancel what still runs; return every request cancelled in all."""
        # One turn of the loop first, so tasks uvicorn has just cancelled get
        # to count themselves rather than being cancelled twice.
        await asyncio.sleep(0)
        left = list(self.running)
        for task in left:
            task.cancel()
        self.running.clear()
        self.closing = lambda: False
        return self.cancelled + len(left)


def _check_seconds(name: str, value: object, *, zero: bool) -> None:
    valid = (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and (value >= 0 if zero else value > 0)
    )
    if not valid:
        rule = "0 or more" if zero else "above 0"
        raise ValueError(f"{name} must be a number of seconds, {rule} -- got {value!r}")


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


def build_app(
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
    wrap_app: AppWrapper | None = None,
) -> ASGIApp:
    """Build the ASGI app :func:`serve_http` serves, without serving it.

    The router of :func:`build_host_router` with the caller's layer around it:
    every keyword of :func:`serve_http` that shapes the app, with the same
    meaning and default, so an app built here with the keywords a deployment
    passes to :func:`serve_http` answers as the deployed one does. Run it
    with :func:`running_app`, for a test that sends requests through host
    routing, FastMCP's guard, the body limit and the outer layer without
    opening a port.

    The app's lifespan must run before it can serve an MCP request, and the
    FastMCP server's lifespan must be held open around it;
    :func:`running_app` does both. A ``lifespan`` scope reaches the router
    whatever ``wrap_app`` returns.

    With ``trusted_proxies``, the peer the router judges is the one the
    transport reports -- ``httpx.ASGITransport(client=...)`` in a test. A
    caller that serves the app under its own uvicorn turns uvicorn's proxy
    handling off (``proxy_headers=False``).

    Args:
        server: The FastMCP server backing every identity.
        base_urls: Every public base URL to serve under, canonical first.
        auth_for: Builds the auth provider for one base URL.
        path: See :func:`build_host_router`.
        json_response: See :func:`build_host_router`.
        stateless_http: See :func:`build_host_router`.
        middleware: See :func:`build_host_router`.
        host_origin_protection: See :func:`build_host_router`.
        allowed_hosts: See :func:`build_host_router`.
        allowed_origins: See :func:`build_host_router`.
        session_idle_timeout: See :func:`build_host_router`.
        max_request_body_size: See :func:`build_host_router`.
        trusted_proxies: See :func:`build_host_router`.
        strict_hosts: See :func:`build_host_router`.
        wrap_app: See :func:`serve_http`.

    Raises:
        ValueError: For an argument :func:`build_host_router` refuses.
    """
    router = build_host_router(
        server,
        base_urls,
        auth_for,
        path=path,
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
    return _wrapped(router, wrap_app)


@asynccontextmanager
async def _open_storage(client_storage: ClientStorage | None) -> AsyncGenerator[None]:
    """Hold the OAuth state store open, if there is one.

    One store for every hostname. The providers of different hostnames are
    separate OAuth identities but one server: a second store per hostname
    would split one deployment's state, and a backend connection per hostname
    would multiply its clients for nothing. FastMCP's default file store is
    shared the same way -- its directory depends only on the signing key.
    """
    if client_storage is None:
        yield
        return
    await client_storage.open()
    try:
        yield
    finally:
        await client_storage.close()


@asynccontextmanager
async def _server_lifespan(server: FastMCP) -> AsyncGenerator[None]:
    """Hold the FastMCP server's lifespan open around the per-hostname apps.

    The one place this package uses FastMCP's private lifespan manager, and
    why fastmcp is capped below 5: the public per-app lifespans each enter
    this same manager through their session manager, so they share one server
    lifespan only because it is reference-counted -- a property no public API
    promises. Holding it open here, as ``run_http_async`` does, keeps the
    server lifespan running from before the first child starts until after
    the last one stops. Switch to the public ``server.lifespan_context()``
    once a fastmcp release ships it (PrefectHQ/fastmcp#5648, PR #6447).
    """
    async with server._lifespan_manager():
        yield


@asynccontextmanager
async def _asgi_lifespan(app: ASGIApp) -> AsyncGenerator[None]:
    """Run ``app``'s ASGI lifespan: startup on entering, shutdown on leaving.

    What an ASGI server does for the app it serves, for an app nobody serves.
    """
    inbox: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    started = asyncio.Event()
    failures: list[str] = []

    async def send(message: Any) -> None:
        if message["type"] == "lifespan.startup.complete":
            started.set()
        elif message["type"].endswith(".failed"):
            failures.append(message.get("message", ""))

    scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    lifespan = asyncio.ensure_future(app(scope, inbox.get, send))
    await inbox.put({"type": "lifespan.startup"})
    startup = asyncio.ensure_future(started.wait())
    try:
        await asyncio.wait({lifespan, startup}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        lifespan.cancel()
        raise
    finally:
        startup.cancel()
    if not started.is_set():
        # The app ended instead of starting. Its own error says why; an app
        # that only reported the failure gets one made of its message.
        await lifespan
        raise RuntimeError(
            f"The app's lifespan startup failed: {failures[0]}"
            if failures
            else "The app ended its lifespan without starting"
        )
    try:
        yield
    finally:
        await inbox.put({"type": "lifespan.shutdown"})
        await lifespan
    if failures:
        raise RuntimeError(f"The app's lifespan shutdown failed: {failures[0]}")


@asynccontextmanager
async def running_app(
    server: FastMCP,
    app: ASGIApp,
    *,
    client_storage: ClientStorage | None = None,
) -> AsyncGenerator[ASGIApp]:
    """Run an app from :func:`build_app` in-process: no uvicorn, no network.

    Everything :func:`serve_http` does around uvicorn: it opens
    ``client_storage``, holds the FastMCP server's lifespan open, and runs the
    app's ASGI lifespan -- startup on entering, shutdown on leaving -- which
    starts and stops every hostname's session manager. Requests then go to
    the app directly::

        app = build_app(server, [base_url], auth_for, strict_hosts=True)
        async with running_app(server, app) as app:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url=base_url) as c:
                response = await c.post("/mcp", ...)

    This is the supported way to run the lifespan of an app built here; no
    caller needs FastMCP's private lifespan manager.

    An external store's providers are built by ``auth_for`` in
    :func:`build_app`, before the store is opened here. Building a provider
    does not touch the store; using it does, and that happens inside the
    block. :func:`serve_http` opens the store first, so that a store it
    cannot reach stops the server before any provider exists.

    One ``running_app`` per app at a time: an app's lifespan is not
    re-entrant. Entering again after the block has ended is fine.

    Args:
        server: The FastMCP server the app was built over.
        app: The app from :func:`build_app`, or a router from
            :func:`build_host_router`.
        client_storage: The store from
            :func:`~fastmcp_seaworthy.storage.build_client_storage`, if any.
            Opened on entering, before the app starts, and closed on leaving,
            after it stopped.

    Raises:
        Exception: Whatever made a child app's startup fail, inside an
            exception group when a child that had already started unwinds
            through its task group. Nothing stays open then.
    """
    async with (
        _open_storage(client_storage),
        _server_lifespan(server),
        _asgi_lifespan(app),
    ):
        yield app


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
    on_shutdown_requested: ShutdownCallback | None = None,
    on_started: StartedCallback | None = None,
    shutdown_delay: float = 0.0,
    drain_timeout: float | None = None,
) -> ServeOutcome:
    """Serve ``server`` under every base URL until uvicorn stops.

    Mirrors ``FastMCP.run_http_async`` -- same settings fallbacks, same uvicorn
    configuration, same keyword surface and more -- but serves the app from
    :func:`build_app`, a router over one app per hostname, instead of a
    single app. The keywords are spelled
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

        on_shutdown_requested: Called with the signal number when the first
            termination signal arrives, before anything closes; awaited if it
            returns an awaitable. The place to report "not ready", so the
            platform stops sending traffic. It must return promptly: nothing
            bounds the wait, and the shutdown goes no further until it has
            returned or a second signal forces the end. An exception in it is
            logged and does not stop the shutdown. Also called for a signal
            that aborts the start, before serving begins: the function then
            returns only once it has, but a listener bound meanwhile is
            closed without waiting for it.
        on_started: Called once the server is serving: after the app's
            lifespan has started and the listener is bound, before uvicorn's
            main loop. Receives the ``(host, port)`` of every listener as
            bound, so ``port=0`` reports the port the system chose; an IPv6
            host comes without brackets, and a Unix-domain listener is left
            out. Awaited if it returns an awaitable; requests are already
            being served meanwhile. Never called when the lifespan or the
            bind fails, nor after a termination signal that came before this
            point, since serving then never begins. The place to log or
            record "started". It must return promptly: nothing bounds the
            wait but a second signal, which cancels it. An exception in it is
            logged and serving goes on.
        shutdown_delay: Seconds the server keeps accepting and serving new
            requests after the first signal, before it closes its listener.
            On Kubernetes a pod that receives ``SIGTERM`` leaves the Service
            endpoints only a moment later; a server that closes at once
            refuses the requests still routed to it. ``0``, the default,
            closes at once. Does not apply to a signal that arrives before
            serving begins: there is nothing to keep serving.
        drain_timeout: Seconds the requests in flight get to finish once the
            listener is closed; those still running then are cancelled.
            ``None`` keeps 2 seconds, as ``FastMCP.run_http_async`` has it.
            Cannot be combined with ``timeout_graceful_shutdown`` in
            ``uvicorn_config``, which is the same value.

    Shutdown:
        The first ``SIGTERM`` or ``SIGINT`` (or ``SIGBREAK`` on Windows) calls
        ``on_shutdown_requested`` and starts the ``shutdown_delay``, during
        which the server serves as before. Then the listener closes, idle
        connections with it, and the requests in flight get ``drain_timeout``
        seconds; those still running at its end are cancelled, counted, and
        logged once as a number. A second signal at any point ends serving
        at once. The signals are handled here and not raised again
        afterwards: the function returns, and the caller decides how the
        process exits. The handlers are uvicorn's, which installs them only
        on the main thread, once ``serve_http`` hands over to uvicorn: after
        the store is opened and the server's lifespan has started.

        A first signal that arrives before serving begins -- before the
        point where ``on_started`` would be called -- aborts the start
        instead: ``on_shutdown_requested`` is called and awaited as above,
        ``shutdown_delay`` does not apply, ``on_started`` is not called, and
        no request is served. A signal before uvicorn's startup skips the
        startup: the app's lifespan does not start and nothing is bound. A
        signal during it, while the app's lifespan starts, lets uvicorn bind
        the listener, which is closed again at once, before uvicorn's main
        loop; the app's lifespan is then shut down as after any run. The
        returned outcome has ``started=False``. A second signal ends the wait
        for ``on_shutdown_requested`` here too.

    Returns:
        The signal that ended serving, the number of requests cancelled,
        whether a second signal forced the end, and whether serving began.

    Raises:
        ValueError: For an argument :func:`build_host_router` refuses, for
            ``trusted_proxies`` together with ``proxy_headers`` or
            ``forwarded_allow_ips`` in ``uvicorn_config`` -- two places
            deciding whom to trust is a mistake -- for a ``shutdown_delay``
            below 0, or for a ``drain_timeout`` that is not above 0 or is
            given next to ``timeout_graceful_shutdown`` in
            ``uvicorn_config``; before the store is opened and before uvicorn
            starts.
    """
    from fastmcp.utilities.cli import log_server_banner

    _check_max_request_body_size(max_request_body_size)
    _check_seconds("shutdown_delay", shutdown_delay, zero=True)
    if drain_timeout is not None:
        _check_seconds("drain_timeout", drain_timeout, zero=False)
        if "timeout_graceful_shutdown" in (uvicorn_config or {}):
            raise ValueError(
                "drain_timeout cannot be combined with timeout_graceful_shutdown "
                "in uvicorn_config: they are the same value"
            )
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

    # Opened before any provider is built, so a store the server cannot reach
    # stops it here rather than at the first sign-in.
    async with _open_storage(client_storage):
        app = build_app(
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
            wrap_app=wrap_app,
        )

        if show_banner:
            log_server_banner(server=server)

        config_kwargs: dict[str, Any] = {
            "timeout_graceful_shutdown": (
                DEFAULT_DRAIN_TIMEOUT if drain_timeout is None else drain_timeout
            ),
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

        # uvicorn runs the app's ASGI lifespan; the rest is what running_app
        # does around an app nobody serves.
        with temporary_log_level(log_level):
            async with _server_lifespan(server):
                for base_url in base_urls:
                    logger.info(
                        "Serving MCP server at %s%s", base_url.rstrip("/"), mcp_path
                    )
                counter = _RequestCounter(app)
                uvicorn_server = _Server(
                    uvicorn.Config(counter, host=host, port=port, **config_kwargs),
                    on_shutdown_requested=on_shutdown_requested,
                    on_started=on_started,
                    shutdown_delay=shutdown_delay,
                )
                counter.closing = lambda: uvicorn_server.should_exit
                await uvicorn_server.serve()
                cancelled = await counter.cancel_running()
                if cancelled:
                    logger.warning(
                        "Cancelled %d request(s) still running at the end of the "
                        "shutdown",
                        cancelled,
                    )
                return ServeOutcome(
                    signal=uvicorn_server.signal,
                    cancelled_requests=cancelled,
                    forced=uvicorn_server.forced,
                    started=uvicorn_server.serving_began,
                )
