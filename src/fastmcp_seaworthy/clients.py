"""Limit which OAuth clients an ``OAuthProxy`` accepts.

Why this exists
---------------
A server whose auth provider is an ``OAuthProxy`` (``OIDCProxy``,
``AWSCognitoProvider``, ``GoogleProvider``, ``AzureProvider``, ...) is the
OAuth authorization server its MCP clients talk to. The upstream IdP never sees
those clients: every token reaching it names the proxy's own upstream
application. Which MCP client software may connect can therefore only be
decided at the proxy -- and FastMCP's ``OAuthProxy`` accepts every client that
presents a Client ID Metadata Document (CIMD) URL and every client that
registers through Dynamic Client Registration (DCR).

That matters wherever tool results may only reach service providers the
operator has vetted: the vendor of the MCP client is one, because the client
sends the tool results to its LLM. :class:`ClientAllowlist` names the clients
that may connect, read from one environment variable in every consumer, and
:meth:`ClientAllowlist.apply` enforces it on any ``OAuthProxy`` subclass.

CIMD makes such a list possible: a CIMD ``client_id`` is an HTTPS URL under a
domain its publisher controls, so it is attributable and can be allowed by
publisher. A DCR ``client_id`` is random and anonymous, so there is nothing to
list, and an allowlist turns DCR off.

Whether DCR is offered is a setting of its own, :class:`DynamicClientRegistration`
(``DCR_ENABLED``): by default it follows the allowlist, an open server can turn
it off to accept CIMD clients only, and a server that keeps it on gets
registration quotas and an expiry for registrations that never got a token,
because ``/register`` is unauthenticated and writes into the shared store.

One client is not attributable by its ``client_id`` alone: some clients send
the proxy's upstream ``client_id`` directly instead of registering, and FastMCP
accepts any redirect URI for that one -- whoever knows the ``client_id`` would
receive the authorization code. Listing it therefore needs the redirect URIs
it may use, in ``ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import unquote, urlsplit

from fastmcp.server.auth.oauth_proxy import OAuthProxy
from fastmcp.server.auth.oauth_proxy.models import ProxyDCRClient
from fastmcp.server.auth.redirect_validation import validate_redirect_uri
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import InvalidRedirectUriError
from pydantic import AnyUrl, Field
from starlette.responses import JSONResponse
from starlette.routing import Route

if TYPE_CHECKING:
    from key_value.aio.protocols import AsyncKeyValue
    from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
    from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger(__name__)

ProxyT = TypeVar("ProxyT", bound=OAuthProxy)

_ALLOWLIST_ATTRIBUTE = "_fastmcp_seaworthy_client_allowlist"
"""Marks a provider :meth:`ClientAllowlist.apply` has already wrapped."""

_SEPARATORS = re.compile(r"[\s,]+")

_QUOTA_COLLECTION = "fastmcp-seaworthy-dcr-quota"
"""Where the registration counters live in the provider's ``client_storage``."""

_DAY = 24 * 60 * 60

_HOSTNAME = re.compile(r"[a-z0-9.-]{1,253}")


def _now() -> float:
    """The clock the registration quota counts in; patched by the tests."""
    return time.time()


def _redact(client_id: str) -> str:
    """Name a refused ``client_id`` in the log without writing it out in full.

    Anyone can send any ``client_id``, so a refused one is attacker-chosen
    text: logging it verbatim would let it flood or forge log lines. The hash
    still tells repeated attempts apart and matches a value an operator
    already has; for an ``https://`` URL the host says which publisher it
    claims to be.
    """
    digest = hashlib.sha256(client_id.encode("utf-8", "surrogatepass")).hexdigest()
    redacted = f"sha256:{digest[:16]}"
    if client_id[:8].lower() == "https://":
        host = urlsplit(client_id).hostname
        if host and _HOSTNAME.fullmatch(host):
            redacted += f" under https://{host}/"
    return redacted


def _check_entry(position: int, entry: str) -> None:
    """Refuse an entry that cannot mean what it looks like it means.

    The message names the entry's position and the setting, never the entry
    itself, like every other settings error in this library.
    """
    where = f"ALLOWED_CLIENT_IDS entry {position}"
    if not entry or _SEPARATORS.search(entry):
        raise ValueError(f"{where} is empty or contains a comma or whitespace")
    if "*" in entry:
        # A glob such as https://claude.ai* would also match
        # https://claude.ai.attacker.example/ -- a host anyone can register.
        raise ValueError(
            f"{where} contains '*': wildcards are not supported. To allow every "
            "client a publisher serves under a path, end an https:// URL with '/'"
        )
    scheme = entry.split(":", 1)[0].lower()
    if scheme == "http":
        raise ValueError(
            f"{where} is an http:// URL: a client ID metadata document is only "
            "ever served over https://, so it could never match"
        )
    if scheme != "https":
        return  # An opaque client_id, matched exactly.
    parts = urlsplit(entry)
    if not parts.hostname or "@" in parts.netloc:
        raise ValueError(f"{where} is an https:// URL without a plain host")
    if parts.query or parts.fragment or entry.endswith(("?", "#")):
        raise ValueError(f"{where} is an https:// URL with a query or fragment")
    if not parts.path:
        raise ValueError(
            f"{where} is an https:// URL without a path, which no client ID "
            "metadata document has. End it with '/' to allow every client under "
            "that host"
        )
    if _has_dot_segment(parts.path):
        raise ValueError(f"{where} contains a '.' or '..' path segment")


def _has_dot_segment(path: str) -> bool:
    """Whether ``path`` has a ``.`` or ``..`` segment, percent-encoded or not.

    A client_id ``https://example.com/clients/../uploads/x`` starts with the
    prefix ``https://example.com/clients/`` but names -- and is fetched as --
    a document outside it.
    """
    return any(unquote(segment) in (".", "..") for segment in path.split("/"))


def _is_prefix(entry: str) -> bool:
    return entry.lower().startswith("https://") and entry.endswith("/")


def _split(raw: str | None) -> tuple[str, ...]:
    return tuple(entry for entry in _SEPARATORS.split(raw or "") if entry)


def _parse_mode(raw: str | None) -> bool | None:
    value = (raw or "auto").strip().lower()
    modes = {"auto": None, "true": True, "false": False}
    if value not in modes:
        raise ValueError(f"DCR_ENABLED must be auto, true or false -- got {raw!r}")
    return modes[value]


def _parse_count(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if not raw:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        raise ValueError(
            f"{name} must be a whole number of 0 or more -- got {raw!r}"
        ) from None


@dataclass(frozen=True)
class DynamicClientRegistration:
    """Whether an ``OAuthProxy`` offers Dynamic Client Registration, and its limits.

    FastMCP's ``OAuthProxy`` always offers DCR, and ``/register`` is
    unauthenticated: anyone can write a client into the store every replica
    shares, as often as they like, and the client stays there. This setting
    states the server's policy instead:

    - ``enabled=None`` (``auto``, the default) offers DCR exactly when there
      is no client allowlist -- the coupling :class:`ClientAllowlist` always
      had.
    - ``enabled=False`` turns DCR off. Without an allowlist this leaves an open
      server that accepts every CIMD client but no DCR client, including the
      ones that registered before.
    - ``enabled=True`` keeps DCR on, for local and test setups for instance.
      It cannot be combined with an allowlist: a DCR ``client_id`` is random,
      so it could never be on the list.

    While DCR is on, the remaining attributes limit it. Every count of ``0``
    turns its limit off.

    Attributes:
        enabled: ``None`` for ``auto``, ``True`` or ``False``.
        max_registrations_per_ip: Registrations one source address may make
            per quota window; an IPv6 /64 counts as one address. The address
            is the one the ASGI server reports:
            behind a reverse proxy, let uvicorn trust its ``X-Forwarded-For``
            (``FORWARDED_ALLOW_IPS``), or every client counts as the proxy.
        max_registrations: Registrations all sources together may make per
            quota window. Once used up, nobody can register until the window
            ends, so it bounds store growth at the price of letting a few
            sources lock everyone else out of DCR for that long; CIMD clients
            are not affected.
        quota_window_seconds: The length of the fixed window both quotas count
            in. The (n+1)-th registration in a window is answered with ``429``
            and a ``Retry-After`` for the window's end.
        unused_registration_ttl_seconds: How long a registration stays in the
            store before its client got a first token. A client that completes
            a sign-in keeps its registration; one that never does disappears
            after this time. Only applies when the provider has no
            ``client_registration_ttl_seconds`` of its own (FastMCP 4.2.7 and
            later), which then decides the lifetime instead.

    The counters live in the provider's ``client_storage``, so every replica
    sharing a store shares the quotas. They are read and written without a
    lock, so concurrent registrations can overshoot a quota by the number of
    registrations in flight; it bounds abuse, it does not count exactly.

    Raises:
        ValueError: From construction, for a negative count or a window that
            is not positive.
    """

    enabled: bool | None = None
    max_registrations_per_ip: int = 10
    max_registrations: int = 100
    quota_window_seconds: int = 60 * 60
    unused_registration_ttl_seconds: int = 30 * _DAY

    def __post_init__(self) -> None:
        if self.enabled not in (None, True, False):
            raise ValueError("DCR_ENABLED must be auto, true or false")
        for name, value in (
            ("DCR_MAX_REGISTRATIONS_PER_IP", self.max_registrations_per_ip),
            ("DCR_MAX_REGISTRATIONS", self.max_registrations),
            (
                "DCR_UNUSED_REGISTRATION_TTL_SECONDS",
                self.unused_registration_ttl_seconds,
            ),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a whole number of 0 or more")
        window = self.quota_window_seconds
        if isinstance(window, bool) or not isinstance(window, int) or window <= 0:
            raise ValueError("DCR_QUOTA_WINDOW_SECONDS must be a positive whole number")

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None
    ) -> DynamicClientRegistration:
        """Read the policy from the environment, the same way in every consumer.

        =========================================  ===================================
        Variable                                   Attribute (default)
        =========================================  ===================================
        ``DCR_ENABLED``                            ``enabled`` (``auto``)
        ``DCR_MAX_REGISTRATIONS_PER_IP``           ``max_registrations_per_ip`` (10)
        ``DCR_MAX_REGISTRATIONS``                  ``max_registrations`` (100)
        ``DCR_QUOTA_WINDOW_SECONDS``               ``quota_window_seconds`` (3600)
        ``DCR_UNUSED_REGISTRATION_TTL_SECONDS``    ``unused_registration_ttl_seconds``
                                                   (2592000, 30 days)
        =========================================  ===================================

        ``DCR_ENABLED`` is ``auto``, ``true`` or ``false``, in any case. Empty
        values count as unset.

        Args:
            environ: Where to read from. Defaults to ``os.environ``.

        Raises:
            ValueError: For a value :class:`DynamicClientRegistration` refuses.
        """
        env = os.environ if environ is None else environ
        defaults = cls()
        return cls(
            enabled=_parse_mode(env.get("DCR_ENABLED")),
            max_registrations_per_ip=_parse_count(
                env, "DCR_MAX_REGISTRATIONS_PER_IP", defaults.max_registrations_per_ip
            ),
            max_registrations=_parse_count(
                env, "DCR_MAX_REGISTRATIONS", defaults.max_registrations
            ),
            quota_window_seconds=_parse_count(
                env, "DCR_QUOTA_WINDOW_SECONDS", defaults.quota_window_seconds
            ),
            unused_registration_ttl_seconds=_parse_count(
                env,
                "DCR_UNUSED_REGISTRATION_TTL_SECONDS",
                defaults.unused_registration_ttl_seconds,
            ),
        )

    @property
    def has_quota(self) -> bool:
        """Whether any registration quota is set."""
        return bool(self.max_registrations_per_ip or self.max_registrations)

    def describe(self) -> str:
        """Name the limits of an enabled DCR, for the startup log."""
        quotas = []
        if self.max_registrations_per_ip:
            quotas.append(f"{self.max_registrations_per_ip} per source address")
        if self.max_registrations:
            quotas.append(f"{self.max_registrations} in total")
        limits = (
            f"at most {' and '.join(quotas)} per {self.quota_window_seconds}s"
            if quotas
            else "no registration quota"
        )
        if self.unused_registration_ttl_seconds:
            limits += (
                "; registrations without a token expire after "
                f"{self.unused_registration_ttl_seconds}s"
            )
        else:
            limits += "; registrations never expire"
        return limits


def _quota_source(address: str) -> str:
    """The unit one per-source quota counts: an IPv4 address or an IPv6 /64.

    A single IPv6 subscriber usually holds a whole /64, so counting each /128
    on its own would hand one actor as many quotas as addresses it cares to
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


class _RegistrationQuota:
    """Fixed-window counters of successful registrations, kept in the store."""

    def __init__(self, store: AsyncKeyValue, policy: DynamicClientRegistration):
        self._store = store
        self._policy = policy

    def _keys(self, source: str) -> tuple[int, list[tuple[str, int]]]:
        window = self._policy.quota_window_seconds
        index = math.floor(_now() / window)
        # The address is hashed so the store holds no client addresses.
        source_hash = hashlib.sha256(_quota_source(source).encode()).hexdigest()[:32]
        keys = []
        if self._policy.max_registrations_per_ip:
            keys.append(
                (f"ip:{source_hash}:{index}", self._policy.max_registrations_per_ip)
            )
        if self._policy.max_registrations:
            keys.append((f"total:{index}", self._policy.max_registrations))
        return index, keys

    async def _count(self, key: str) -> int:
        entry = await self._store.get(key=key, collection=_QUOTA_COLLECTION)
        count = entry.get("count") if entry else None
        return count if isinstance(count, int) else 0

    async def retry_after(self, source: str) -> int | None:
        """Seconds until the window ends when a quota is used up, else ``None``."""
        index, keys = self._keys(source)
        for key, limit in keys:
            if await self._count(key) >= limit:
                window = self._policy.quota_window_seconds
                return max(1, math.ceil((index + 1) * window - _now()))
        return None

    async def record(self, source: str) -> None:
        _, keys = self._keys(source)
        for key, _limit in keys:
            await self._store.put(
                key=key,
                value={"count": await self._count(key) + 1},
                collection=_QUOTA_COLLECTION,
                ttl=self._policy.quota_window_seconds,
            )


class _RegistrationQuotaApp:
    """Wrap the ``/register`` route's ASGI app with the registration quota.

    A class rather than a function: Starlette would take a plain ``async def``
    endpoint for a request handler, not an ASGI app.
    """

    def __init__(self, app: ASGIApp, quota: _RegistrationQuota):
        self._app = app
        self._quota = quota

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self._app(scope, receive, send)
            return
        client = scope.get("client")
        source = str(client[0]) if client else "unknown"
        retry_after = await self._quota.retry_after(source)
        if retry_after is not None:
            logger.warning(
                "Refused dynamic client registration: registration quota used up "
                "(DCR_MAX_REGISTRATIONS_PER_IP / DCR_MAX_REGISTRATIONS)"
            )
            response = JSONResponse(
                {
                    "error": "temporarily_unavailable",
                    "error_description": (
                        "Too many client registrations; retry after "
                        f"{retry_after} seconds"
                    ),
                },
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return

        status = 0

        async def send_and_note_status(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        await self._app(scope, receive, send_and_note_status)
        if status == 201:
            await self._quota.record(source)


def _is_dcr_client(client: Any, upstream_client_id: str) -> bool:
    """Whether ``client`` is a stored DCR registration: neither CIMD nor upstream."""
    return (
        isinstance(client, ProxyDCRClient)
        and client.cimd_document is None
        and client.client_id != upstream_client_id
    )


class _UpstreamClient(ProxyDCRClient):
    """The client FastMCP synthesizes for its upstream ``client_id``, narrowed.

    FastMCP builds that client to accept any redirect URI, or those matching
    ``allowed_client_redirect_uris`` when the provider sets it. This one
    additionally requires a match in ``upstream_redirect_uris``, so the
    operator's provider-wide restriction, if any, still applies.
    """

    upstream_redirect_uris: list[str] = Field(default_factory=list, exclude=True)

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        resolved = super().validate_redirect_uri(redirect_uri)
        if not validate_redirect_uri(resolved, self.upstream_redirect_uris):
            raise InvalidRedirectUriError(
                f"Redirect URI '{resolved}' is not allowed for this client by "
                "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS"
            )
        return resolved


@dataclass(frozen=True)
class ClientAllowlist:
    """The OAuth clients an ``OAuthProxy`` accepts, or every client when empty.

    Each entry matches a ``client_id`` in one of two ways:

    - **Exactly**, for any entry: a CIMD URL such as
      ``https://claude.ai/oauth/mcp-oauth-client-metadata``, or an opaque
      ``client_id`` such as that of the upstream application's static
      client, which some clients send directly instead of registering.
    - **As a prefix**, for an ``https://`` URL ending in ``/``:
      ``https://claude.ai/`` allows every client published under that host,
      ``https://example.com/clients/`` every client under that path. Because
      the entry's host is followed by a ``/``, ``https://claude.ai/`` never
      matches ``https://claude.ai.attacker.example/...``; a ``client_id``
      with a ``.`` or ``..`` path segment never matches a prefix.

    No wildcards. Comparison is case-sensitive and on the string as sent.

    Attributes:
        client_ids: The entries. Empty means no allowlist: every client may
            sign in.
        upstream_client_redirect_uris: The redirect URIs a client sending the
            provider's upstream ``client_id`` may use, in the pattern syntax of
            FastMCP's ``allowed_client_redirect_uris`` (``http://localhost:*``,
            ``https://*.example.com/callback``). Required when ``client_ids``
            allows the upstream ``client_id``, and applied to that client only:
            a CIMD client stays bound to the redirect URIs its own document
            lists.
        registration: Whether Dynamic Client Registration is offered and how
            it is limited; see :class:`DynamicClientRegistration`. By default
            it is on exactly when ``client_ids`` is empty.

    Raises:
        ValueError: From construction, for an entry with a wildcard, an
            ``http://`` URL, or an ``https://`` URL without a path or with a
            query, fragment, credentials or dot segment; for redirect URIs
            without any client ID; or for ``client_ids`` together with
            ``registration.enabled=True``.
    """

    client_ids: tuple[str, ...] = ()
    upstream_client_redirect_uris: tuple[str, ...] = ()
    registration: DynamicClientRegistration = DynamicClientRegistration()

    def __post_init__(self) -> None:
        # A list would make the frozen dataclass unhashable and mutable from
        # outside; normalize it here rather than reject it.
        object.__setattr__(self, "client_ids", tuple(self.client_ids))
        object.__setattr__(
            self,
            "upstream_client_redirect_uris",
            tuple(self.upstream_client_redirect_uris),
        )
        for position, entry in enumerate(self.client_ids, start=1):
            _check_entry(position, entry)
        for position, entry in enumerate(self.upstream_client_redirect_uris, 1):
            if not entry or _SEPARATORS.search(entry):
                raise ValueError(
                    f"ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS entry {position} is "
                    "empty or contains a comma or whitespace"
                )
        if self.upstream_client_redirect_uris and not self.client_ids:
            raise ValueError(
                "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS has no effect without "
                "ALLOWED_CLIENT_IDS listing the upstream client_id"
            )
        if self.client_ids and self.registration.enabled is True:
            raise ValueError(
                "DCR_ENABLED=true cannot be combined with ALLOWED_CLIENT_IDS: a "
                "client_id from dynamic client registration is random, so it can "
                "never be on the allowlist. Unset DCR_ENABLED (or set it to auto "
                "or false) to keep the allowlist, or unset ALLOWED_CLIENT_IDS to "
                "offer registration"
            )

    @property
    def enabled(self) -> bool:
        """Whether there is an allowlist at all."""
        return bool(self.client_ids)

    @property
    def registration_enabled(self) -> bool:
        """Whether Dynamic Client Registration is offered, ``auto`` resolved."""
        if self.registration.enabled is None:
            return not self.enabled
        return self.registration.enabled

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ClientAllowlist:
        """Read the allowlist from the environment, the same way in every consumer.

        ==========================================  ==================================
        Variable                                    Attribute
        ==========================================  ==================================
        ``ALLOWED_CLIENT_IDS``                      ``client_ids``
        ``ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS``   ``upstream_client_redirect_uris``
        ``DCR_*``                                   ``registration``, see
                                                    :meth:`DynamicClientRegistration.from_env`
        ==========================================  ==================================

        Entries are separated by commas, whitespace or both, so a value can be
        one line or a YAML block scalar. Unset or empty means no allowlist.

        Args:
            environ: Where to read from. Defaults to ``os.environ``.

        Raises:
            ValueError: For an entry :class:`ClientAllowlist` refuses, a
                ``DCR_*`` value :class:`DynamicClientRegistration` refuses, or
                ``DCR_ENABLED=true`` together with ``ALLOWED_CLIENT_IDS``.
        """
        env = os.environ if environ is None else environ
        return cls(
            client_ids=_split(env.get("ALLOWED_CLIENT_IDS")),
            upstream_client_redirect_uris=_split(
                env.get("ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS")
            ),
            registration=DynamicClientRegistration.from_env(env),
        )

    def allows(self, client_id: str) -> bool:
        """Whether ``client_id`` may connect. Always true without an allowlist."""
        if not self.enabled:
            return True
        for entry in self.client_ids:
            if client_id == entry:
                return True
            if (
                _is_prefix(entry)
                and client_id.startswith(entry)
                and not _has_dot_segment(urlsplit(client_id).path)
            ):
                return True
        return False

    def describe(self) -> str:
        """Name the clients accepted, for the startup log.

        Client IDs are public -- every client sends its own in the clear -- so
        unlike the signing key they can be logged.
        """
        if not self.enabled:
            if self.registration_enabled:
                return (
                    "Every OAuth client accepted: ALLOWED_CLIENT_IDS is not set; "
                    "dynamic client registration enabled, "
                    f"{self.registration.describe()}"
                )
            return (
                "Every CIMD client accepted: ALLOWED_CLIENT_IDS is not set; "
                "dynamic client registration disabled by DCR_ENABLED=false"
            )
        description = (
            "OAuth clients limited to "
            f"{', '.join(self.client_ids)}; dynamic client registration disabled"
        )
        if self.upstream_client_redirect_uris:
            description += (
                "; the upstream client_id limited to redirect URIs "
                f"{', '.join(self.upstream_client_redirect_uris)}"
            )
        return description

    def apply(self, provider: ProxyT) -> ProxyT:
        """Enforce the allowlist and the DCR policy on ``provider``, and return it.

        Call it on every provider before its routes are built -- in the
        ``auth_for`` factory handed to :func:`~fastmcp_seaworthy.serve.serve_http`,
        for instance -- so each hostname's provider enforces the same policy.
        A consumer can call it unconditionally: every setting has a default.

        With an allowlist:

        - ``get_client`` returns ``None`` -- which the endpoints answer with an
          OAuth error -- for every ``client_id`` the list does not allow,
          before anything else happens: a CIMD URL not on the list is never
          fetched, a stored DCR client is never loaded, and the upstream
          ``client_id`` some clients send directly is accepted only when
          listed. The token endpoint looks clients up the same way, so removing
          an entry also stops that client from refreshing its tokens; access
          tokens already issued stay valid until they expire. The refused
          ``client_id`` is logged as a hash, never in full.
        - The upstream ``client_id``, when listed, may only redirect to
          ``upstream_client_redirect_uris`` -- on top of the provider's
          ``allowed_client_redirect_uris``, if set.
        - Dynamic client registration is off (see below). A DCR ``client_id``
          is random, so it could never be on the list.

        With DCR off -- an allowlist, or ``DCR_ENABLED=false`` -- the
        ``/register`` route and the ``registration_endpoint`` in the
        authorization-server metadata disappear, and ``register_client``
        raises ``RegistrationError``. Without an allowlist, clients that
        registered through DCR before are refused too, so only CIMD clients
        and the upstream ``client_id`` remain.

        With DCR on, ``/register`` answers ``429`` once a registration quota
        of the window is used up, and a registration expires unless its client
        gets a token within ``unused_registration_ttl_seconds``.

        Raises:
            TypeError: If ``provider`` is not an ``OAuthProxy`` while there is
                an allowlist or ``DCR_ENABLED=false``. A ``RemoteAuthProvider``
                such as ``KeycloakAuthProvider`` leaves the IdP as the
                authorization server, so clients and registration are limited
                there; without either setting such a provider is returned
                untouched.
            ValueError: If a policy was already applied to ``provider``, or if
                ``client_ids`` allows the provider's upstream ``client_id`` but
                ``upstream_client_redirect_uris`` is empty.
        """
        registration_enabled = self.registration_enabled
        if not isinstance(provider, OAuthProxy):
            if self.enabled or not registration_enabled:
                raise TypeError(
                    "ClientAllowlist.apply needs an OAuthProxy; with any other "
                    "provider the IdP is the authorization server, so limit the "
                    "clients there"
                )
            return provider
        if getattr(provider, _ALLOWLIST_ATTRIBUTE, None) is not None:
            raise ValueError("A client allowlist is already applied to this provider")

        if self.enabled or not registration_enabled:
            self._limit_clients(provider)
        if registration_enabled:
            self._limit_registration(provider)
        else:
            self._disable_registration(provider)
        setattr(provider, _ALLOWLIST_ATTRIBUTE, self)
        return provider

    def _limit_clients(self, provider: OAuthProxy) -> None:
        """Refuse unlisted clients and, without DCR, every DCR client."""
        upstream_client_id = provider._upstream_client_id
        refuse_dcr_clients = not self.enabled  # The allowlist decides otherwise.
        upstream_redirect_uris: list[str] | None = None
        if self.enabled:
            upstream_allowed = self.allows(upstream_client_id)
            if upstream_allowed and not self.upstream_client_redirect_uris:
                # FastMCP's synthesized client for this ID accepts any redirect
                # URI, so the entry would let in whoever knows the ID -- every
                # client.
                raise ValueError(
                    "ALLOWED_CLIENT_IDS allows the provider's upstream client_id, "
                    "which then accepts any redirect URI: set "
                    "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS to the redirect URIs "
                    "the clients sending it use"
                )
            if self.upstream_client_redirect_uris and not upstream_allowed:
                logger.warning(
                    "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS is set, but "
                    "ALLOWED_CLIENT_IDS does not allow the provider's upstream "
                    "client_id, so it has no effect"
                )
            if upstream_allowed:
                upstream_redirect_uris = list(self.upstream_client_redirect_uris)
            if provider._cimd_manager is None and any(
                entry.lower().startswith("https://") for entry in self.client_ids
            ):
                logger.warning(
                    "ALLOWED_CLIENT_IDS lists https:// client IDs, but the "
                    "provider has CIMD disabled (enable_cimd=False), so they can "
                    "never connect"
                )

        lookup = provider.get_client

        async def get_client(client_id: str) -> OAuthClientInformationFull | None:
            if not self.allows(client_id):
                logger.warning(
                    "Refused OAuth client %s: not allowed by ALLOWED_CLIENT_IDS",
                    _redact(client_id),
                )
                return None
            client = await lookup(client_id)
            if refuse_dcr_clients and _is_dcr_client(client, upstream_client_id):
                logger.warning(
                    "Refused OAuth client %s: registered through dynamic client "
                    "registration, which DCR_ENABLED=false turns off",
                    _redact(client_id),
                )
                return None
            if (
                upstream_redirect_uris is not None
                and client_id == upstream_client_id
                and isinstance(client, ProxyDCRClient)
            ):
                # dict(), not model_dump(): it keeps the fields excluded from
                # serialization, such as allow_unregistered_redirect_uris.
                return _UpstreamClient.model_construct(
                    **dict(client), upstream_redirect_uris=upstream_redirect_uris
                )
            return client

        # Instance attributes shadow the class's methods for every caller --
        # the SDK's handlers, FastMCP's client authenticator and consent page
        # alike all look them up on the provider. Set through the instance
        # dict because they are plain functions, not methods taking self.
        vars(provider).update(get_client=get_client)

    def _disable_registration(self, provider: OAuthProxy) -> None:
        reason = "ALLOWED_CLIENT_IDS is set" if self.enabled else "DCR_ENABLED=false"
        detail = (
            "only allowlisted clients may connect"
            if self.enabled
            else "clients identify themselves with a client ID metadata document"
        )

        async def register_client(client_info: OAuthClientInformationFull) -> None:
            logger.warning("Refused dynamic client registration: %s", reason)
            raise RegistrationError(
                "invalid_client_metadata",
                f"Dynamic client registration is disabled on this server; {detail}",
            )

        vars(provider).update(register_client=register_client)
        # Read when the routes are built: disabled, the SDK neither mounts
        # /register nor advertises registration_endpoint.
        if provider.client_registration_options is not None:
            provider.client_registration_options.enabled = False

    def _limit_registration(self, provider: OAuthProxy) -> None:
        """Add the registration quota and the expiry of unused registrations."""
        policy = self.registration
        if policy.has_quota:
            quota = _RegistrationQuota(provider._client_storage, policy)
            build_routes = provider.get_routes

            def get_routes(mcp_path: str | None = None) -> list[Route]:
                routes = build_routes(mcp_path)
                for route in routes:
                    if isinstance(route, Route) and route.path == "/register":
                        route.app = _RegistrationQuotaApp(route.app, quota)
                return routes

            vars(provider).update(get_routes=get_routes)

        ttl = policy.unused_registration_ttl_seconds
        if not ttl or getattr(provider, "_client_registration_ttl_seconds", None):
            # FastMCP's own lifetime, where set, is renewed on every token and
            # would be undone by keeping a used registration forever.
            return
        upstream_client_id = provider._upstream_client_id
        client_store = provider._client_store
        register = provider.register_client

        async def register_client(client_info: OAuthClientInformationFull) -> None:
            await register(client_info)
            if client_info.client_id is None:
                return
            stored = await client_store.get(key=client_info.client_id)
            if stored is not None:
                await client_store.put(key=client_info.client_id, value=stored, ttl=ttl)

        async def keep_registration(client: OAuthClientInformationFull) -> None:
            """Drop the expiry of a registration whose client got a token."""
            client_id = client.client_id
            if client_id is None or client_id == upstream_client_id:
                return
            try:
                stored = await client_store.get(key=client_id)
                if stored is not None and _is_dcr_client(stored, upstream_client_id):
                    await client_store.put(key=client_id, value=stored)
            except Exception:
                # The tokens are issued already; failing now would only cost
                # the client them. The registration then expires as unused.
                logger.warning(
                    "Could not keep the registration of OAuth client %s",
                    _redact(client_id),
                    exc_info=True,
                )

        exchange_code = provider.exchange_authorization_code
        exchange_assertion = provider.exchange_identity_assertion

        async def exchange_authorization_code(
            client: OAuthClientInformationFull, authorization_code: Any
        ) -> OAuthToken:
            token = await exchange_code(client, authorization_code)
            await keep_registration(client)
            return token

        async def exchange_identity_assertion(
            client: OAuthClientInformationFull, params: Any
        ) -> OAuthToken:
            # SEP-990: a registered client may get its tokens through an
            # identity assertion instead of a sign-in.
            token = await exchange_assertion(client, params)
            await keep_registration(client)
            return token

        vars(provider).update(
            register_client=register_client,
            exchange_authorization_code=exchange_authorization_code,
            exchange_identity_assertion=exchange_identity_assertion,
        )
