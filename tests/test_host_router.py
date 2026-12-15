from contextlib import asynccontextmanager

import pytest

from fastmcp_seaworthy.host_router import (
    HostRouter,
    _request_host,
    check_distinct_hosts,
    host_of,
    split_base_urls,
)

# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeApp:
    """Minimal stand-in for a StarletteWithLifespan child app.

    Records the scopes it is called with and whether its lifespan is currently
    entered, which is what the routing and lifespan tests assert on.
    """

    def __init__(self, name):
        self.name = name
        self.calls = []
        self.events = []
        self.started = False

    async def __call__(self, scope, receive, send):
        self.calls.append(scope)

    def lifespan(self, app):
        assert app is self, "child lifespan must be passed its own app"

        @asynccontextmanager
        async def _cm():
            self.started = True
            self.events.append("startup")
            try:
                yield
            finally:
                self.started = False
                self.events.append("shutdown")

        return _cm()


async def noop_receive():
    """Routing tests dispatch but never read a body; FakeApp ignores these.

    Real callables rather than None so the calls match HostRouter's ASGI
    signature -- a None here would type-check as a lie about the contract.
    """
    raise AssertionError("routing tests never read the request body")


async def noop_send(message):
    raise AssertionError("routing tests never send a response")


def http_scope(host=None):
    headers = [(b"accept", b"*/*")]
    if host is not None:
        headers.insert(0, (b"host", host.encode("latin-1")))
    return {"type": "http", "headers": headers}


# ---------------------------------------------------------------------------
# host_of
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "base_url,expected",
    [
        ("https://mcp.example.com", "mcp.example.com"),
        ("https://MCP.Example.COM/", "mcp.example.com"),
        ("https://mcp.example.com:8443/base", "mcp.example.com"),
        ("http://localhost:8000", "localhost"),
        ("https://[::1]:8000", "::1"),
    ],
)
def test_host_of_normalizes(base_url, expected):
    """Case, port and path are stripped so table keys and Host headers compare
    on the same footing."""
    assert host_of(base_url) == expected


@pytest.mark.parametrize("bad", ["mcp.example.com", "", "/just/a/path"])
def test_host_of_rejects_values_without_a_hostname(bad):
    """A bare hostname is a common config slip; catching it here beats shipping
    an identity that can never be routed to."""
    with pytest.raises(ValueError, match="no hostname"):
        host_of(bad)


# ---------------------------------------------------------------------------
# split_base_urls / check_distinct_hosts
# ---------------------------------------------------------------------------


def test_split_base_urls_keeps_order_and_drops_blanks():
    """Canonical first, as configured; a trailing comma or the whitespace of a
    wrapped manifest line is not an identity."""
    assert split_base_urls(" https://mcp.example.io , ,https://mcp.example.com,") == [
        "https://mcp.example.io",
        "https://mcp.example.com",
    ]


@pytest.mark.parametrize("raw", ["", " , ,"])
def test_split_base_urls_rejects_a_value_with_no_url(raw):
    with pytest.raises(ValueError, match="no usable base URL"):
        split_base_urls(raw)


def test_split_base_urls_rejects_a_bare_hostname():
    with pytest.raises(ValueError, match="no hostname"):
        split_base_urls("https://mcp.example.io,mcp.example.com")


def test_check_distinct_hosts_names_both_colliding_urls():
    """Differing only in scheme, port or path is still one hostname, and the
    error names both entries so the operator can find them."""
    with pytest.raises(ValueError, match="mcp.example.com.*mcp.example.com:8443"):
        check_distinct_hosts(["https://mcp.example.com", "http://mcp.example.com:8443"])


def test_check_distinct_hosts_accepts_distinct_hosts():
    check_distinct_hosts(["https://mcp.example.io", "https://mcp.example.com"])


# ---------------------------------------------------------------------------
# _request_host
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "header,expected",
    [
        ("mcp.example.com", "mcp.example.com"),
        ("MCP.Example.com", "mcp.example.com"),
        ("mcp.example.com:8443", "mcp.example.com"),
        ("  mcp.example.com  ", "mcp.example.com"),
        ("[::1]:8000", "::1"),
        ("[::1]", "::1"),
    ],
)
def test_request_host_parses_header(header, expected):
    assert _request_host(http_scope(header)) == expected


@pytest.mark.parametrize("header", [None, ""])
def test_request_host_returns_none_without_a_usable_header(header):
    """HTTP/1.0 clients and some probes send no Host at all."""
    assert _request_host(http_scope(header)) is None


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------


def test_rejects_empty_app_map():
    with pytest.raises(ValueError, match="at least one app"):
        HostRouter({}, canonical_base_url="https://mcp.example.com")


def test_rejects_base_urls_sharing_a_hostname():
    """Two identities on one hostname cannot be told apart by the Host header,
    so the last one would silently shadow the first."""
    apps = {
        "https://mcp.example.com": FakeApp("a"),
        "https://mcp.example.com:8443": FakeApp("b"),
    }
    with pytest.raises(ValueError, match="same hostname"):
        HostRouter(apps, canonical_base_url="https://mcp.example.com")


def test_rejects_canonical_not_among_apps():
    apps = {"https://mcp.example.com": FakeApp("a")}
    with pytest.raises(ValueError, match="not among the routed base URLs"):
        HostRouter(apps, canonical_base_url="https://other.example.com")


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_routes_each_host_to_its_own_app():
    """The whole point: a request for the alias hostname is served by the alias
    identity, not by the canonical one."""
    primary, alias = FakeApp("primary"), FakeApp("alias")
    router = HostRouter(
        {"https://mcp.example.io": primary, "https://mcp.example.com": alias},
        canonical_base_url="https://mcp.example.io",
    )

    await router(http_scope("mcp.example.com"), noop_receive, noop_send)
    assert len(alias.calls) == 1
    assert primary.calls == []

    await router(http_scope("mcp.example.io"), noop_receive, noop_send)
    assert len(primary.calls) == 1


@pytest.mark.asyncio
async def test_matches_host_case_insensitively_and_ignores_port():
    primary, alias = FakeApp("primary"), FakeApp("alias")
    router = HostRouter(
        {"https://mcp.example.io": primary, "https://mcp.example.com": alias},
        canonical_base_url="https://mcp.example.io",
    )

    await router(http_scope("MCP.Example.COM:443"), noop_receive, noop_send)
    assert len(alias.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("host", [None, "10.0.1.7", "unknown.example.net"])
async def test_falls_back_to_canonical_for_absent_or_unknown_host(host):
    """Kubernetes probes address the pod IP and scanners send anything at all;
    both must still get a working app rather than a routing error."""
    primary, alias = FakeApp("primary"), FakeApp("alias")
    router = HostRouter(
        {"https://mcp.example.io": primary, "https://mcp.example.com": alias},
        canonical_base_url="https://mcp.example.io",
    )

    await router(http_scope(host), noop_receive, noop_send)
    assert len(primary.calls) == 1
    assert alias.calls == []


@pytest.mark.asyncio
async def test_single_host_router_serves_everything_from_its_only_app():
    """The single-hostname deployment runs the same code path, so it must stay
    indistinguishable from having no router at all."""
    only = FakeApp("only")
    router = HostRouter(
        {"https://mcp.example.com": only},
        canonical_base_url="https://mcp.example.com",
    )

    await router(http_scope("mcp.example.com"), noop_receive, noop_send)
    await router(http_scope("something.else"), noop_receive, noop_send)
    await router(http_scope(None), noop_receive, noop_send)
    assert len(only.calls) == 3


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------


class LifespanDriver:
    """Drives the ASGI lifespan protocol against a router and records replies."""

    def __init__(self):
        self.incoming = ["lifespan.startup", "lifespan.shutdown"]
        self.sent = []

    async def receive(self):
        return {"type": self.incoming.pop(0)}

    async def send(self, message):
        self.sent.append(message)


@pytest.mark.asyncio
async def test_lifespan_starts_and_stops_every_child():
    """Starlette only propagates lifespan into apps reached through routing, so
    children entered by the router would otherwise never start their session
    managers."""
    primary, alias = FakeApp("primary"), FakeApp("alias")
    router = HostRouter(
        {"https://mcp.example.io": primary, "https://mcp.example.com": alias},
        canonical_base_url="https://mcp.example.io",
    )
    driver = LifespanDriver()

    await router({"type": "lifespan"}, driver.receive, driver.send)

    assert [m["type"] for m in driver.sent] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
    ]
    assert primary.events == ["startup", "shutdown"]
    assert alias.events == ["startup", "shutdown"]
    assert not primary.started and not alias.started


@pytest.mark.asyncio
async def test_failing_child_startup_reports_failure_and_unwinds():
    """A half-started server must not report itself ready: the already-started
    children are torn down and uvicorn is told startup failed."""

    class ExplodingApp(FakeApp):
        def lifespan(self, app):
            @asynccontextmanager
            async def _cm():
                raise RuntimeError("session manager unavailable")
                yield  # pragma: no cover - unreachable, satisfies the CM shape

            return _cm()

    healthy = FakeApp("healthy")
    router = HostRouter(
        {
            "https://mcp.example.io": healthy,
            "https://mcp.example.com": ExplodingApp("x"),
        },
        canonical_base_url="https://mcp.example.io",
    )
    driver = LifespanDriver()

    with pytest.raises(RuntimeError, match="session manager unavailable"):
        await router({"type": "lifespan"}, driver.receive, driver.send)

    assert driver.sent[-1]["type"] == "lifespan.startup.failed"
    assert healthy.events == ["startup", "shutdown"]


# ---------------------------------------------------------------------------
# Trusted proxies
# ---------------------------------------------------------------------------

PROXY = "10.0.0.7"


def proxied_scope(client, *, host_header="10.0.0.7", **forwarded):
    """A request as a proxy at ``client`` hands it on, ``forwarded`` being its
    ``X-Forwarded-*`` headers by the part after the prefix."""
    headers = [(b"host", host_header.encode("latin-1")), (b"accept", b"*/*")]
    for name, values in forwarded.items():
        for value in [values] if isinstance(values, str) else values:
            headers.append((f"x-forwarded-{name}".encode(), value.encode("latin-1")))
    return {
        "type": "http",
        "scheme": "http",
        "client": (client, 40000) if client else None,
        "headers": headers,
    }


def two_hosts(**kwargs):
    primary, alias = FakeApp("primary"), FakeApp("alias")
    router = HostRouter(
        {"https://mcp.example.io": primary, "https://mcp.example.com": alias},
        canonical_base_url="https://mcp.example.io",
        **kwargs,
    )
    return router, primary, alias


def header(scope, name):
    return [value for key, value in scope["headers"] if key == name]


async def test_a_trusted_proxys_forwarded_host_selects_the_identity():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(
        PROXY, host="mcp.example.com", proto="https", **{"for": "203.0.113.5"}
    )

    await router(scope, noop_receive, noop_send)

    assert primary.calls == []
    (seen,) = alias.calls
    # The child, and FastMCP's guard in it, sees the hostname the client used.
    assert header(seen, b"host") == [b"mcp.example.com"]
    # X-Forwarded-For and -Proto are applied as uvicorn would apply them.
    assert seen["client"][0] == "203.0.113.5"
    assert seen["scheme"] == "https"


async def test_the_forwarded_host_replaces_a_host_the_proxy_rewrote():
    """An ingress that forwards to the pod IP sends that as ``Host``."""
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY)
    scope["headers"] = [
        (b"host", b"10.0.0.9:8080"),
        (b"x-forwarded-host", b"mcp.example.com"),
    ]

    await router(scope, noop_receive, noop_send)

    assert primary.calls == []
    assert header(alias.calls[0], b"host") == [b"mcp.example.com"]


async def test_an_untrusted_peers_forwarded_headers_are_not_acted_on():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope("198.51.100.9", proto="https", **{"for": "203.0.113.5"})
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))

    await router(scope, noop_receive, noop_send)

    assert alias.calls == []
    (seen,) = primary.calls
    assert header(seen, b"host") == [b"10.0.0.7"]
    assert seen["client"][0] == "198.51.100.9"
    assert seen["scheme"] == "http"
    # Kept for the child to log, but nothing acted on them.
    assert header(seen, b"x-forwarded-host") == [b"mcp.example.com"]


@pytest.mark.parametrize(
    "forwarded",
    [
        ["evil.example, mcp.example.com"],
        ["evil.example", "mcp.example.com"],
        ["mcp.example.io,evil.example , mcp.example.com"],
    ],
)
async def test_the_last_forwarded_host_counts(forwarded):
    """Each proxy appends, so the last entry is the trusted proxy's own; the
    ones before it are what the client sent that proxy."""
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY)
    scope["headers"] += [(b"x-forwarded-host", value.encode()) for value in forwarded]

    await router(scope, noop_receive, noop_send)

    assert primary.calls == []
    assert header(alias.calls[0], b"host") == [b"mcp.example.com"]


async def test_the_forwarded_host_is_matched_without_case_and_port():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY)
    scope["headers"].append((b"x-forwarded-host", b"MCP.Example.com:8443"))

    await router(scope, noop_receive, noop_send)

    assert primary.calls == []
    # Handed on as received, port included, for the guard to judge.
    assert header(alias.calls[0], b"host") == [b"MCP.Example.com:8443"]


async def test_an_unknown_forwarded_host_gets_the_canonical_identity():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(
        PROXY, host_header="mcp.example.com", host="other.example.net"
    )

    await router(scope, noop_receive, noop_send)

    assert alias.calls == []
    assert header(primary.calls[0], b"host") == [b"other.example.net"]


@pytest.mark.parametrize("forwarded", [b"", b"mcp.example.com, "])
async def test_an_empty_forwarded_host_leaves_the_host_header_in_charge(forwarded):
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY, host_header="mcp.example.io", **{"for": "203.0.113.5"})
    scope["headers"].append((b"x-forwarded-host", forwarded))

    await router(scope, noop_receive, noop_send)

    assert alias.calls == []
    (seen,) = primary.calls
    assert header(seen, b"host") == [b"mcp.example.io"]
    assert seen["client"][0] == "203.0.113.5"


@pytest.mark.parametrize(
    ("trusted", "peer", "is_trusted"),
    [
        (["10.0.0.0/8"], "10.20.30.40", True),
        (["10.0.0.0/8"], "11.0.0.1", False),
        (["fd00::/8"], "fd12:3456::1", True),
        (["fd00::/8"], "2001:db8::1", False),
        (["fd00::/8", "10.0.0.7"], "10.0.0.7", True),
        ("10.0.0.7, fd00::/8", "fd00::1", True),
        (["10.0.0.0/8"], "::ffff:10.20.30.40", True),
        (["10.0.0.0/8"], "::ffff:11.0.0.1", False),
        (["::ffff:10.0.0.0/104"], "::ffff:10.20.30.40", False),
        ("*", "203.0.113.5", True),
        (["*"], None, True),
        (["10.0.0.7"], None, False),
        (["10.0.0.7"], "not-an-address", False),
        ([], "10.0.0.7", False),
        ("", "10.0.0.7", False),
    ],
)
async def test_which_peers_are_trusted(trusted, peer, is_trusted):
    router, primary, alias = two_hosts(trusted_proxies=trusted)
    scope = proxied_scope(peer)
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))

    await router(scope, noop_receive, noop_send)

    assert bool(alias.calls) is is_trusted
    assert bool(primary.calls) is not is_trusted


async def test_an_ipv4_mapped_proxy_has_its_forwarded_address_applied():
    """A dual-stack listener reports an IPv4 proxy as ``::ffff:a.b.c.d``;
    uvicorn's middleware, which applies the address, compares spellings."""
    router, _, alias = two_hosts(trusted_proxies=["10.0.0.0/8"])
    scope = proxied_scope("::ffff:10.0.0.7", host="mcp.example.com", proto="https")
    scope["headers"].append((b"x-forwarded-for", b"203.0.113.5"))

    await router(scope, noop_receive, noop_send)

    (seen,) = alias.calls
    assert seen["client"][0] == "203.0.113.5"
    assert seen["scheme"] == "https"
    assert scope["client"][0] == "::ffff:10.0.0.7"


async def test_a_scope_without_a_client_is_untrusted():
    """Some test transports report no peer at all."""
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY)
    del scope["client"]
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))

    await router(scope, noop_receive, noop_send)

    assert alias.calls == []
    assert len(primary.calls) == 1


async def test_websocket_scopes_get_the_same_handling():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY, proto="https")
    scope["type"] = "websocket"
    scope["scheme"] = "ws"
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))

    await router(scope, noop_receive, noop_send)

    assert primary.calls == []
    (seen,) = alias.calls
    assert header(seen, b"host") == [b"mcp.example.com"]
    assert seen["scheme"] == "wss"


async def test_the_callers_scope_is_left_as_it_was():
    """A layer around the router keeps the scope it passed in: its log names
    the peer and the Host that really arrived."""
    router, _, alias = two_hosts(trusted_proxies=[PROXY])
    scope = proxied_scope(PROXY, proto="https", **{"for": "203.0.113.5"})
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))
    before = {**scope, "headers": list(scope["headers"])}

    await router(scope, noop_receive, noop_send)

    assert scope == before
    assert alias.calls[0] is not scope


async def test_without_trusted_proxies_no_forwarded_header_is_acted_on():
    router, primary, alias = two_hosts()
    scope = proxied_scope(PROXY, proto="https", **{"for": "203.0.113.5"})
    scope["headers"].append((b"x-forwarded-host", b"mcp.example.com"))

    await router(scope, noop_receive, noop_send)

    assert alias.calls == []
    # The very scope, untouched: nothing between the router and the child.
    assert primary.calls[0] is scope
    assert scope["client"][0] == PROXY


@pytest.mark.parametrize(
    "entry", ["proxy.example.com", "10.0.0.300", "10.0.0.7/8", "unix:/run/proxy.sock"]
)
def test_a_trusted_proxy_must_be_an_address_a_network_or_a_star(entry):
    """Stricter than uvicorn, which takes any literal: a typo in an address
    would otherwise be a proxy that silently never matches."""
    with pytest.raises(ValueError, match="trusted_proxies entry"):
        two_hosts(trusted_proxies=[entry])


async def test_lifespan_is_unchanged_by_trusted_proxies():
    router, primary, alias = two_hosts(trusted_proxies=[PROXY])
    messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    sent = []

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message["type"])

    await router({"type": "lifespan"}, receive, send)

    assert sent == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
    assert primary.events == alias.events == ["startup", "shutdown"]


# ---------------------------------------------------------------------------
# Strict hosts
# ---------------------------------------------------------------------------


async def refused_by(router, scope):
    """The response the router itself sends for ``scope``."""
    sent = []

    async def send(message):
        sent.append(message)

    await router(scope, noop_receive, send)
    return sent


@pytest.mark.parametrize(
    ("host", "served_by"),
    [("mcp.example.io", "primary"), ("MCP.Example.com:443", "alias")],
)
async def test_strict_hosts_serve_the_configured_hostnames(host, served_by):
    router, primary, alias = two_hosts(strict_hosts=True)

    await router(http_scope(host), noop_receive, noop_send)

    assert [app.name for app in (primary, alias) if app.calls] == [served_by]


@pytest.mark.parametrize(
    "host",
    [
        "other.example.net",
        "localhost:8000",
        "127.0.0.1",
        "[::1]",
        "10.0.0.9:8080",
        None,
        "",
    ],
)
async def test_strict_hosts_refuse_any_other_host_and_none(host):
    """Also the loopback names and the server's own address, which FastMCP's
    guard admits whatever its allowed_hosts say."""
    router, primary, alias = two_hosts(strict_hosts=True)
    scope = http_scope(host)
    scope["server"] = ("10.0.0.9", 8080)

    start, body = await refused_by(router, scope)

    assert primary.calls == alias.calls == []
    assert start["type"] == "http.response.start"
    assert start["status"] == 421
    assert dict(start["headers"])[b"content-type"] == b"text/plain; charset=utf-8"
    assert body == {"type": "http.response.body", "body": b"Misdirected Request"}


async def test_the_refusal_does_not_repeat_the_host_asked_for():
    router, _, _ = two_hosts(strict_hosts=True)

    start, body = await refused_by(router, http_scope("attacker.example"))

    assert b"attacker" not in body["body"]
    assert not any(b"attacker" in value for _, value in start["headers"])


async def test_the_refusal_is_logged_at_debug_level_only(caplog):
    router, _, _ = two_hosts(strict_hosts=True)

    with caplog.at_level("DEBUG", logger="fastmcp_seaworthy.host_router"):
        await refused_by(router, http_scope("other.example.net"))

    assert [record.levelname for record in caplog.records] == ["DEBUG"]


async def test_strict_hosts_judge_the_forwarded_host_of_a_trusted_proxy():
    router, primary, alias = two_hosts(strict_hosts=True, trusted_proxies=[PROXY])

    # Host is the pod IP, unknown; the forwarded host is configured.
    await router(proxied_scope(PROXY, host="mcp.example.com"), noop_receive, noop_send)
    assert primary.calls == []
    assert len(alias.calls) == 1

    # A configured Host does not help a forwarded host that is not.
    start, _ = await refused_by(
        router,
        proxied_scope(PROXY, host_header="mcp.example.com", host="other.example.net"),
    )
    assert start["status"] == 421
    assert len(alias.calls) == 1


async def test_strict_hosts_ignore_the_forwarded_host_of_an_untrusted_peer():
    router, primary, alias = two_hosts(strict_hosts=True, trusted_proxies=[PROXY])

    start, _ = await refused_by(
        router, proxied_scope("198.51.100.9", host="mcp.example.com")
    )

    assert start["status"] == 421
    assert primary.calls == alias.calls == []


async def test_a_strict_router_denies_a_websocket_handshake_with_421():
    router, primary, _ = two_hosts(strict_hosts=True)
    scope = http_scope("other.example.net")
    scope["type"] = "websocket"
    scope["extensions"] = {"websocket.http.response": {}}

    start, body = await refused_by(router, scope)

    assert primary.calls == []
    assert (start["type"], start["status"]) == ("websocket.http.response.start", 421)
    assert body["type"] == "websocket.http.response.body"


async def test_a_strict_router_closes_a_websocket_it_cannot_answer():
    router, primary, _ = two_hosts(strict_hosts=True)
    scope = http_scope("other.example.net")
    scope["type"] = "websocket"

    assert await refused_by(router, scope) == [
        {"type": "websocket.close", "code": 1008}
    ]
    assert primary.calls == []


async def test_a_local_base_url_makes_localhost_a_configured_host():
    app = FakeApp("local")
    router = HostRouter(
        {"http://localhost:8000": app},
        canonical_base_url="http://localhost:8000",
        strict_hosts=True,
    )

    await router(http_scope("localhost:8000"), noop_receive, noop_send)

    assert len(app.calls) == 1


async def test_strict_hosts_leave_lifespan_alone():
    router, primary, alias = two_hosts(strict_hosts=True)
    messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])

    async def receive():
        return next(messages)

    assert [m["type"] for m in await _lifespan_messages(router, receive)] == [
        "lifespan.startup.complete",
        "lifespan.shutdown.complete",
    ]
    assert primary.events == alias.events == ["startup", "shutdown"]


async def _lifespan_messages(router, receive):
    sent = []

    async def send(message):
        sent.append(message)

    await router({"type": "lifespan"}, receive, send)
    return sent
