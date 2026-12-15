"""Host-based ASGI dispatch, so one process can serve several public identities.

Why this exists
---------------
Every FastMCP inbound auth provider is built around a single ``base_url``. That
one value is not cosmetic: it becomes the OAuth 2.0 protected-resource
``resource``, the advertised ``authorization_servers`` entry, every endpoint in
the authorization-server metadata, the ``redirect_uri`` sent to the upstream IdP
at ``/authorize`` *and again* at the callback token exchange, the consent URL,
and the ``iss``/``aud`` of the tokens the server mints. FastMCP never derives it
from the request, so a provider instance can only ever answer as one hostname.

Deployments that must be reachable under more than one public hostname -- an
alias domain for customers whose networks block the primary TLD, a vanity host,
a migration where old and new names run side by side -- therefore cannot be
solved at the ingress. Adding a second host to a load balancer fixes TLS and
routing, but the server still answers OAuth discovery with the *first* hostname,
so the client is sent to a host it may not be able to reach. Rewriting the
hostname in responses at the edge does not work either: it survives the metadata
documents and the redirect, then fails at the server-to-server token exchange,
where the ``redirect_uri`` must byte-match what the IdP saw earlier.

The fix is to stop sharing one identity. FastMCP's ``_lifespan_manager`` is
reference-counted and re-entrant by design, so a single FastMCP server can back
several ASGI apps at once. This module builds one app per public base URL, each
with its own auth provider, and routes requests between them on the ``Host``
header. One process, one tool catalog, N fully correct identities.
:func:`fastmcp_seaworthy.serve.serve_http` assembles and runs exactly that.

Only hostnames derived from configured base URLs are ever matched -- the ``Host``
header selects among them but never defines one, so a forged header can at worst
reach an identity the operator already published.
"""

from __future__ import annotations

import ipaddress
import logging
from contextlib import AsyncExitStack
from typing import TYPE_CHECKING, Any, Protocol, cast
from urllib.parse import urlsplit

from starlette.types import ASGIApp, Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence
    from contextlib import AbstractAsyncContextManager

logger = logging.getLogger(__name__)


class LifespanApp(Protocol):
    """An ASGI app whose lifespan this router is responsible for entering.

    Deliberately structural rather than ``StarletteWithLifespan``: the router
    needs exactly two things from a child -- that it can be called as an ASGI
    app, and that its lifespan can be entered on the child's behalf. Naming a
    FastMCP-internal Starlette subclass here would couple the router to that
    type for no gain and make it untestable without one.
    """

    # `app` is positional-only: Starlette's Lifespan callables take it that way,
    # and the router calls child.lifespan(child) positionally.
    def lifespan(self, app: Any, /) -> AbstractAsyncContextManager[Any]: ...

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None: ...


def host_of(base_url: str) -> str:
    """Return the lower-cased, port-less hostname of ``base_url``.

    ``https://Mcp.Example.com:443/`` -> ``mcp.example.com``. Used both to key
    the routing table and to normalize the inbound ``Host`` header, so the two
    are compared on the same footing.
    """
    hostname = urlsplit(base_url).hostname
    if not hostname:
        raise ValueError(f"base URL has no hostname: {base_url!r}")
    return hostname.lower()


def split_base_urls(raw: str) -> list[str]:
    """Split a comma-separated list of public base URLs into its entries.

    The usual way to configure several hostnames is one environment variable
    holding them all, canonical first. Blank entries are dropped so a trailing
    comma, or the line continuations that creep into Kubernetes manifests and
    ``.env`` files, don't produce an identity with an empty hostname. The result
    is checked with :func:`check_distinct_hosts`.

    Raises:
        ValueError: If nothing usable remains, if an entry has no hostname, or
            if two entries share one.
    """
    base_urls = [entry.strip() for entry in raw.split(",")]
    base_urls = [entry for entry in base_urls if entry]
    if not base_urls:
        raise ValueError(f"no usable base URL in {raw!r}")
    check_distinct_hosts(base_urls)
    return base_urls


def check_distinct_hosts(base_urls: Iterable[str]) -> None:
    """Reject base URL sets the ``Host`` header could not tell apart.

    :class:`HostRouter` rejects them too, but only once the apps are built;
    calling this while reading configuration names the setting that caused it.
    ``host_of`` also rejects a value that isn't a URL at all (e.g. a bare
    hostname), which would otherwise surface much later as an unroutable
    identity.

    Raises:
        ValueError: If an entry has no hostname or two entries share one.
    """
    seen: dict[str, str] = {}
    for base_url in base_urls:
        host = host_of(base_url)
        if host in seen:
            raise ValueError(
                f"base URLs {seen[host]!r} and {base_url!r} share the hostname "
                f"{host!r}; the Host header cannot distinguish them"
            )
        seen[host] = base_url


def _normalize_host(raw: str) -> str | None:
    """The lower-cased, port-less hostname of a ``Host`` header value."""
    host = raw.strip().lower()
    if not host:
        return None
    # IPv6 literals are bracketed ("[::1]:8000"); everything else
    # splits on the first colon.
    if host.startswith("["):
        return host.partition("]")[0].lstrip("[")
    return host.partition(":")[0]


def _request_host(scope: Scope) -> str | None:
    """Extract the port-less hostname a request was addressed to.

    Reads the ``Host`` header, which uvicorn also populates from HTTP/2's
    ``:authority``. Returns ``None`` when the header is absent -- a bare-IP
    request such as a Kubernetes probe, which the caller resolves to the
    canonical app.
    """
    for name, value in scope.get("headers", ()):
        if name == b"host":
            return _normalize_host(value.decode("latin-1"))
    return None


def _forwarded_host(scope: Scope) -> str | None:
    """The host the proxy next to the server forwarded, as it sent it.

    Of several ``X-Forwarded-Host`` entries -- one header with a
    comma-separated value, or several headers -- the last one counts: a
    proxy that appends leaves the entry it wrote last, and the ones before it
    are whatever the client sent that proxy.

    That holds only for a proxy that sets, overwrites or appends to the
    header. One that passes it through untouched leaves the client's own
    entry as the last one, which is why every trusted proxy must write it.
    """
    last = None
    for name, value in scope.get("headers", ()):
        if name == b"x-forwarded-host":
            last = value
    if last is None:
        return None
    return last.decode("latin-1").rpartition(",")[2].strip() or None


class _TrustedProxies:
    """The peers whose ``X-Forwarded-*`` headers the router acts on.

    Entries are IP addresses, networks in CIDR notation, or ``*`` for every
    peer. Anything else is refused: uvicorn's ``forwarded_allow_ips`` also
    accepts arbitrary literals, for the peer name of a Unix socket, which
    would here make a typo in an address a proxy that silently never matches.

    A peer a dual-stack listener reports as an IPv4-mapped IPv6 address
    (``::ffff:10.0.0.5``) counts as the IPv4 address it stands for.
    """

    def __init__(self, trusted: str | Sequence[str]) -> None:
        raw = trusted.split(",") if isinstance(trusted, str) else list(trusted)
        entries = [entry.strip() for entry in raw]
        self.entries: tuple[str, ...] = tuple(entry for entry in entries if entry)
        self.always = "*" in self.entries
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in self.entries:
            if entry == "*":
                continue
            try:
                self._networks.append(ipaddress.ip_network(entry))
            except ValueError:
                raise ValueError(
                    f"trusted_proxies entry {entry!r} is not an IP address, a "
                    "network such as 10.0.0.0/8, or '*'"
                ) from None

    def __contains__(self, peer: object) -> bool:
        if self.always:
            return True
        if not isinstance(peer, str):
            return False
        try:
            address = ipaddress.ip_address(self.unmapped(peer))
        except ValueError:
            return False
        return any(address in network for network in self._networks)

    @staticmethod
    def unmapped(peer: str) -> str:
        """``peer`` as an IPv4 address if it is an IPv4-mapped IPv6 one.

        A listener on ``::`` that also takes IPv4 connections reports their
        peers as ``::ffff:a.b.c.d``, which is in no IPv4 network.
        """
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            return peer
        mapped = getattr(address, "ipv4_mapped", None)
        return peer if mapped is None else str(mapped)

    @property
    def for_uvicorn(self) -> str | list[str]:
        """The same set, as uvicorn's ``ProxyHeadersMiddleware`` takes it."""
        return "*" if self.always else list(self.entries)


_MISDIRECTED_BODY = b"Misdirected Request"
_MISDIRECTED_HEADERS = [
    (b"content-type", b"text/plain; charset=utf-8"),
    (b"content-length", str(len(_MISDIRECTED_BODY)).encode()),
]


async def _misdirected(scope: Scope, send: Send) -> None:
    """Answer ``421 Misdirected Request``, without repeating the host asked for.

    A WebSocket handshake gets the same response where the server supports
    denying one with a response, and a plain denial, which the server turns
    into ``403``, where it does not.
    """
    if scope["type"] == "websocket":
        if "websocket.http.response" not in scope.get("extensions", {}):
            await send({"type": "websocket.close", "code": 1008})
            return
        prefix = "websocket.http.response"
    else:
        prefix = "http.response"
    await send(
        {"type": f"{prefix}.start", "status": 421, "headers": _MISDIRECTED_HEADERS}
    )
    await send({"type": f"{prefix}.body", "body": _MISDIRECTED_BODY})


class HostRouter:
    """ASGI app dispatching to per-hostname child apps.

    Args:
        apps: Child apps keyed by public base URL. Insertion order fixes the
            lifespan startup order.
        canonical_base_url: The base URL whose app answers requests carrying an
            unknown or absent ``Host`` -- Kubernetes probes hitting the pod IP,
            health checkers, and anything else addressing the server directly.
        trusted_proxies: The reverse proxies in front of the server: IP
            addresses, networks (``10.0.0.0/8``, ``fd00::/8``) or ``*``, as a
            sequence or one comma-separated string. ``None``, the default,
            means the router acts on no proxy header. When set, a request
            whose peer -- the address the connection comes from, not one a
            header names -- is on the list is routed on the last
            ``X-Forwarded-Host`` entry, if there is one, and handed to the
            child with that host as its ``Host`` header, so FastMCP's
            Host/Origin guard judges the hostname the client used; its
            ``X-Forwarded-For`` and ``X-Forwarded-Proto`` become the scope's
            ``client`` and ``scheme``, exactly as uvicorn's
            ``ProxyHeadersMiddleware`` applies them. A request from any other
            peer keeps its headers, but nothing acts on them: its own
            ``Host`` decides. Every trusted proxy must set, overwrite or
            append to ``X-Forwarded-Host`` itself: behind one that passes the
            header through, the last entry is the client's own, and the
            client picks the identity -- past ``strict_hosts`` too. Turn
            uvicorn's own proxy handling off
            (``proxy_headers=False``) when using this, as
            :func:`~fastmcp_seaworthy.serve.serve_http` does: it runs before
            the router and replaces the peer's address with the forwarded
            one, after which nobody can tell who sent the headers.
        strict_hosts: Refuse instead of falling back. A request whose host --
            the forwarded host from a trusted proxy, else its ``Host`` -- is
            none of the base URLs' hostnames, or that has none at all, gets
            ``421 Misdirected Request`` from the router and reaches no child.
            That includes ``localhost``, ``127.0.0.1``, ``::1`` and the
            server's own address, which FastMCP's Host/Origin guard admits
            whatever its ``allowed_hosts`` say, so a request through a
            port-forward or from a DNS-rebinding page cannot reach the
            canonical identity. A WebSocket handshake is refused likewise.
            Health probes that address the pod IP must then be answered in
            front of the router, by a layer around it
            (``serve_http(wrap_app=...)``). Off by default.

    Raises:
        ValueError: If ``apps`` is empty, if two base URLs share a hostname
            (the ``Host`` header could not tell them apart), if
            ``canonical_base_url`` is not among ``apps``, or if a
            ``trusted_proxies`` entry is not an address, a network or ``*``.
    """

    def __init__(
        self,
        apps: Mapping[str, LifespanApp],
        canonical_base_url: str,
        *,
        trusted_proxies: str | Sequence[str] | None = None,
        strict_hosts: bool = False,
    ) -> None:
        if not apps:
            raise ValueError("HostRouter requires at least one app")
        if canonical_base_url not in apps:
            raise ValueError(
                f"canonical base URL {canonical_base_url!r} is not among the "
                f"routed base URLs {list(apps)!r}"
            )

        self._children: tuple[LifespanApp, ...] = tuple(apps.values())
        self._by_host: dict[str, LifespanApp] = {}
        for base_url, app in apps.items():
            host = host_of(base_url)
            if host in self._by_host:
                raise ValueError(
                    f"two base URLs resolve to the same hostname {host!r}; "
                    "the Host header cannot distinguish them"
                )
            self._by_host[host] = app

        self._canonical = apps[canonical_base_url]
        self._canonical_host = host_of(canonical_base_url)
        self._strict_hosts = strict_hosts

        self._trusted = (
            None if trusted_proxies is None else _TrustedProxies(trusted_proxies)
        )
        # Each child behind uvicorn's own middleware, for requests a trusted
        # proxy sent. The plain children stay the ones whose lifespan runs:
        # the middleware has no ``lifespan`` to enter.
        self._behind_proxy: dict[int, ASGIApp] = {}
        if self._trusted is not None:
            for child in self._children:
                self._behind_proxy[id(child)] = cast(
                    "ASGIApp",
                    ProxyHeadersMiddleware(
                        cast("Any", child), trusted_hosts=self._trusted.for_uvicorn
                    ),
                )

    def app_for_host(self, host: str | None) -> LifespanApp:
        """Resolve a hostname to its app, falling back to the canonical one."""
        if host is None:
            return self._canonical
        return self._by_host.get(host, self._canonical)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(scope, receive, send)
            return

        host = _request_host(scope)
        from_proxy = self._trusted is not None and self._peer(scope) in self._trusted
        if from_proxy:
            # A copy: the middleware below rewrites ``client`` and ``scheme``
            # in place, and a layer around the router keeps seeing the scope
            # it passed in.
            scope = dict(scope)
            # uvicorn's middleware compares the peer as it is spelled, so it
            # gets an IPv4-mapped one in the spelling the entries use.
            client = scope.get("client")
            if client:
                scope["client"] = (_TrustedProxies.unmapped(client[0]), *client[1:])
            forwarded = _forwarded_host(scope)
            if forwarded is not None:
                host = _normalize_host(forwarded)
                scope["headers"] = [
                    (b"host", forwarded.encode("latin-1")),
                    *(header for header in scope["headers"] if header[0] != b"host"),
                ]
        if self._strict_hosts and (host is None or host not in self._by_host):
            logger.debug("refusing a request for unconfigured Host %r", host)
            await _misdirected(scope, send)
            return
        if host is not None and host not in self._by_host:
            # Not an error: probes, load-balancer health checks and scanners all
            # arrive this way. Serving them from the canonical identity keeps
            # health routes working on the pod IP.
            logger.debug(
                "unrouted Host %r; serving from canonical identity %r",
                host,
                self._canonical_host,
            )
        child = self.app_for_host(host)
        if from_proxy:
            await self._behind_proxy[id(child)](scope, receive, send)
        else:
            await child(scope, receive, send)

    @staticmethod
    def _peer(scope: Scope) -> str | None:
        """The address the connection comes from; ``None`` when unknown."""
        client = scope.get("client")
        return client[0] if client else None

    async def _lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Run every child's lifespan under one parent lifespan.

        Starlette propagates lifespan only into apps reached through routing, so
        the children are entered explicitly here. They share a single
        ``AsyncExitStack``, which unwinds in reverse on shutdown and on a failed
        startup alike.
        """
        started = False
        try:
            async with AsyncExitStack() as stack:
                message = await receive()
                assert message["type"] == "lifespan.startup"
                for child in self._children:
                    await stack.enter_async_context(child.lifespan(child))
                await send({"type": "lifespan.startup.complete"})
                started = True

                message = await receive()
                assert message["type"] == "lifespan.shutdown"
        except BaseException as exc:
            phase = "shutdown" if started else "startup"
            await send({"type": f"lifespan.{phase}.failed", "message": str(exc)})
            raise
        await send({"type": "lifespan.shutdown.complete"})
