"""Request limits shared by the client policy and the OAuth hardening.

Fixed-window counters kept in the provider's ``client_storage``, so every
replica sharing a store shares them, and the ASGI plumbing the limits need:
the source address of a request, a buffered request body that can be replayed
to the wrapped app, and the JSON error responses.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import time
from typing import TYPE_CHECKING

from starlette.responses import JSONResponse

if TYPE_CHECKING:
    from key_value.aio.protocols import AsyncKeyValue
    from starlette.types import Message, Receive, Scope, Send


def now() -> float:
    """The clock the windows count in; patched by the tests."""
    return time.time()


def digest(value: str, length: int = 32) -> str:
    """A hex SHA-256 prefix, so the store and the log hold no raw value."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:length]


def source_of(scope: Scope) -> str:
    """The client address the ASGI server reports for this request.

    Behind a reverse proxy that is the proxy, unless the server trusts its
    ``X-Forwarded-For`` (uvicorn's ``FORWARDED_ALLOW_IPS``).
    """
    client = scope.get("client")
    return str(client[0]) if client else "unknown"


def source_unit(address: str) -> str:
    """The unit a per-address limit counts: an IPv4 address or an IPv6 /64.

    A single IPv6 subscriber usually holds a whole /64, so counting each /128
    on its own would hand one actor as many budgets as addresses it cares to
    use. An IPv4-mapped IPv6 address counts as its IPv4 address; anything
    that is no IP address, such as a Unix socket path, counts as given.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


def source_key(scope: Scope) -> str:
    """The hashed :func:`source_unit` of a request, so the store holds no address."""
    return digest(source_unit(source_of(scope)))


def proxy_hint(scope: Scope) -> str:
    """A note for the log when a limit refuses a loopback or private address.

    That address is most likely a reverse proxy whose ``X-Forwarded-For`` the
    server does not trust, so every client behind it shares one budget.
    """
    try:
        ip = ipaddress.ip_address(source_of(scope))
    except ValueError:
        return ""
    if not (ip.is_loopback or ip.is_private):
        return ""
    return (
        "; the source is a private address, probably a reverse proxy: unless "
        "the server trusts its X-Forwarded-For (trusted_proxies, or uvicorn's "
        "FORWARDED_ALLOW_IPS), every "
        "client behind it shares this limit"
    )


class FixedWindowCounter:
    """Counters that reset at the end of each window of ``window`` seconds.

    They are read and written without a lock, so concurrent requests can
    overshoot a limit by the number in flight: they bound abuse, they do not
    count exactly.
    """

    def __init__(self, store: AsyncKeyValue, collection: str, window: int):
        self._store = store
        self._collection = collection
        self._window = window

    def _index(self) -> int:
        return math.floor(now() / self._window)

    async def _count(self, key: str) -> int:
        entry = await self._store.get(key=key, collection=self._collection)
        count = entry.get("count") if entry else None
        return count if isinstance(count, int) else 0

    async def retry_after(self, limits: list[tuple[str, int]]) -> int | None:
        """Seconds until the window ends if any counter reached its limit."""
        index = self._index()
        for key, limit in limits:
            if limit and await self._count(f"{key}:{index}") >= limit:
                return max(1, math.ceil((index + 1) * self._window - now()))
        return None

    async def record(self, keys: list[str]) -> None:
        index = self._index()
        for key in keys:
            windowed = f"{key}:{index}"
            await self._store.put(
                key=windowed,
                value={"count": await self._count(windowed) + 1},
                collection=self._collection,
                ttl=self._window,
            )


def oauth_error(
    status: int,
    error: str,
    description: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """An OAuth error response, never cached (RFC 6749 section 5.2)."""
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store", **(headers or {})},
    )


def too_many(retry_after: int, what: str) -> JSONResponse:
    return oauth_error(
        429,
        "temporarily_unavailable",
        f"Too many {what}; retry after {retry_after} seconds",
        {"Retry-After": str(retry_after)},
    )


class BodyTooLarge(Exception):
    """The request body exceeds the configured limit."""


async def read_body(receive: Receive, limit: int | None) -> bytes:
    """Read the whole request body, refusing more than ``limit`` bytes."""
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunk = message.get("body", b"")
        size += len(chunk)
        if limit is not None and size > limit:
            raise BodyTooLarge
        chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


def replay(body: bytes, receive: Receive) -> Receive:
    """A ``receive`` that hands ``body`` to the wrapped app once, then waits."""
    sent = False

    async def replayed() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replayed


def declared_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


class StatusRecorder:
    """Wrap ``send`` to remember the response status."""

    def __init__(self, send: Send):
        self._send = send
        self.status = 0

    async def __call__(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
        await self._send(message)
