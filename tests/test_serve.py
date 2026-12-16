"""Tests for serving one FastMCP server under several hostnames."""

from __future__ import annotations

import asyncio
import inspect
import signal
import socket
from collections.abc import Sequence
from contextlib import asynccontextmanager, contextmanager, suppress
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx2
import pytest
import sse_starlette.sse
import uvicorn
from fastmcp import FastMCP
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider

from fastmcp_seaworthy import serve
from fastmcp_seaworthy.host_router import HostRouter
from fastmcp_seaworthy.serve import ServingSettings
from fastmcp_seaworthy.settings import SettingsError
from tests.test_host_router_integration import _initialize_body, _post_mcp, running

PRIMARY = "https://mcp.example.io"
ALIAS = "https://mcp.example.com"


@asynccontextmanager
async def _noop_lifespan():
    yield


def _fake_server():
    server = MagicMock(name="server")
    server._lifespan_manager.side_effect = lambda: _noop_lifespan()
    return server


@contextmanager
def fake_uvicorn():
    """uvicorn replaced by mocks: nothing is served, and what ``serve_http``
    hands to ``Config`` and to its server class can be inspected."""
    with (
        patch.object(serve, "uvicorn") as uvicorn_mod,
        patch.object(serve, "_Server") as server_cls,
    ):
        uvicorn_mod.Server = server_cls
        server_cls.return_value.serve = AsyncMock()
        server_cls.return_value.signal = None
        server_cls.return_value.forced = False
        server_cls.return_value.serving_began = True
        yield uvicorn_mod


def _storage(events: list[str]):
    storage = MagicMock(name="storage")
    storage.open = AsyncMock(side_effect=lambda: events.append("open"))
    storage.close = AsyncMock(side_effect=lambda: events.append("close"))
    return storage


class TestBuildHostRouter:
    def test_one_provider_per_base_url_canonical_first(self):
        built: list[str] = []

        def auth_for(base_url: str):
            built.append(base_url)

        router = serve.build_host_router(FastMCP(name="s"), [PRIMARY, ALIAS], auth_for)

        assert isinstance(router, HostRouter)
        assert built == [PRIMARY, ALIAS]
        assert router.app_for_host(None) is router.app_for_host("mcp.example.io")
        assert router.app_for_host("mcp.example.com") is not router.app_for_host(
            "mcp.example.io"
        )

    def test_rejects_no_base_url(self):
        with pytest.raises(ValueError, match="at least one base URL"):
            serve.build_host_router(FastMCP(name="s"), [], lambda _: None)

    def test_rejects_colliding_hostnames_before_building_any_provider(self):
        auth_for = MagicMock(return_value=None)
        with pytest.raises(ValueError, match="share the hostname"):
            serve.build_host_router(
                FastMCP(name="s"), [ALIAS, "http://mcp.example.com:8080"], auth_for
            )
        auth_for.assert_not_called()

    def test_fastmcp_settings_are_the_defaults(self):
        """Unset keywords fall back to FastMCP's settings, as http_app() does,
        so FASTMCP_* environment variables keep working."""
        with patch.object(serve, "create_streamable_http_app") as create_app:
            serve.build_host_router(FastMCP(name="s"), [PRIMARY], lambda _: None)

        kwargs = create_app.call_args.kwargs
        settings = serve.fastmcp.settings
        assert kwargs["streamable_http_path"] == settings.streamable_http_path
        # ``or False``: FastMCP 4.2.9 made the setting optional, None meaning off.
        assert kwargs["host_origin_protection"] == (
            settings.http_host_origin_protection or False
        )
        assert kwargs["allowed_hosts"] == settings.http_allowed_hosts
        assert kwargs["session_idle_timeout"] == settings.http_session_idle_timeout

    def test_explicit_keywords_reach_every_app(self):
        with patch.object(serve, "create_streamable_http_app") as create_app:
            serve.build_host_router(
                FastMCP(name="s"),
                [PRIMARY, ALIAS],
                lambda _: None,
                path="/custom",
                stateless_http=True,
                allowed_hosts=["mcp.example.io", "mcp.example.com"],
            )

        for call in create_app.call_args_list:
            assert call.kwargs["streamable_http_path"] == "/custom"
            assert call.kwargs["stateless_http"] is True
            assert call.kwargs["allowed_hosts"] == ["mcp.example.io", "mcp.example.com"]

    def test_the_body_limit_reaches_every_app(self):
        with patch.object(serve, "create_streamable_http_app") as create_app:
            serve.build_host_router(
                FastMCP(name="s"),
                [PRIMARY, ALIAS],
                lambda _: None,
                max_request_body_size=1024,
            )

        assert [
            call.kwargs["max_request_body_size"] for call in create_app.call_args_list
        ] == [1024, 1024]

    def test_without_a_body_limit_fastmcp_keeps_its_default(self):
        """``None`` is handed on, not a number of this package's choosing."""
        with patch.object(serve, "create_streamable_http_app") as create_app:
            serve.build_host_router(FastMCP(name="s"), [PRIMARY], lambda _: None)

        assert create_app.call_args.kwargs["max_request_body_size"] is None

    @pytest.mark.parametrize("value", [0, -1, True, 1.5, "1024"])
    def test_rejects_a_body_limit_that_is_not_a_positive_whole_number(self, value):
        auth_for = MagicMock(return_value=None)
        with pytest.raises(ValueError, match="max_request_body_size"):
            serve.build_host_router(
                FastMCP(name="s"), [PRIMARY], auth_for, max_request_body_size=value
            )
        auth_for.assert_not_called()


class TestServeHttp:
    """The store is opened once per process, before any provider exists, and
    closed once uvicorn stops -- whether it stopped cleanly or not."""

    async def test_store_is_opened_before_providers_and_closed_after_serving(self):
        events: list[str] = []
        storage = _storage(events)

        def auth_for(base_url: str):
            events.append(f"auth {base_url}")

        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock(
                side_effect=lambda: events.append("serve")
            )
            await serve.serve_http(
                _fake_server(),
                [PRIMARY, ALIAS],
                auth_for,
                client_storage=storage,
                show_banner=False,
            )

        assert events == ["open", f"auth {PRIMARY}", f"auth {ALIAS}", "serve", "close"]

    async def test_store_is_closed_when_serving_fails(self):
        events: list[str] = []
        storage = _storage(events)
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(OSError, match="address in use"),
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock(
                side_effect=OSError("address in use")
            )
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                client_storage=storage,
                show_banner=False,
            )

        assert events == ["open", "close"]

    async def test_banner_is_shown_once_by_default_before_serving(self):
        """One banner for the server, not one per hostname, as run_http_async
        shows -- and only once the store is open, so a store that cannot be
        used fails startup without a banner suggesting the server is up."""
        events: list[str] = []
        server = _fake_server()
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
            patch(
                "fastmcp.utilities.cli.log_server_banner",
                side_effect=lambda server: events.append("banner"),
            ) as banner,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock(
                side_effect=lambda: events.append("serve")
            )
            await serve.serve_http(
                server,
                [PRIMARY, ALIAS],
                lambda _: None,
                client_storage=_storage(events),
            )

        banner.assert_called_once_with(server=server)
        assert events == ["open", "banner", "serve", "close"]

    async def test_a_store_that_cannot_open_stops_startup_before_serving(self):
        storage = MagicMock(name="storage")
        storage.open = AsyncMock(side_effect=ValueError("Cannot use DynamoDB table"))
        storage.close = AsyncMock()
        auth_for = MagicMock(return_value=None)
        with (
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(ValueError, match="Cannot use DynamoDB table"),
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                auth_for,
                client_storage=storage,
                show_banner=False,
            )

        auth_for.assert_not_called()
        uvicorn_mod.Server.assert_not_called()
        # ClientStorage.open() closes the backend itself on a failed setup.
        storage.close.assert_not_called()

    async def test_server_lifespan_is_held_around_uvicorn(self):
        events: list[str] = []

        @asynccontextmanager
        async def lifespan():
            events.append("lifespan enter")
            yield
            events.append("lifespan exit")

        server = MagicMock(name="server")
        server._lifespan_manager.side_effect = lambda: lifespan()
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock(
                side_effect=lambda: events.append("serve")
            )
            await serve.serve_http(server, [PRIMARY], lambda _: None, show_banner=False)

        assert events == ["lifespan enter", "serve", "lifespan exit"]

    async def test_uvicorn_gets_fastmcps_defaults_and_caller_overrides(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter") as router_cls,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                host="127.0.0.1",
                port=9000,
                uvicorn_config={"timeout_graceful_shutdown": 5},
            )

        args, kwargs = uvicorn_mod.Config.call_args
        assert args[0].app is router_cls.return_value
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9000
        assert kwargs["lifespan"] == "on"
        assert kwargs["timeout_graceful_shutdown"] == 5

    async def test_stateless_is_an_alias_for_stateless_http(self):
        with (
            patch.object(serve, "build_host_router") as build_router,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                stateless=True,
            )

        assert build_router.call_args.kwargs["stateless_http"] is True

    async def test_the_body_limit_is_passed_on(self):
        with (
            patch.object(serve, "build_host_router") as build_router,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                max_request_body_size=1024,
            )

        assert build_router.call_args.kwargs["max_request_body_size"] == 1024

    async def test_an_invalid_body_limit_is_refused_before_anything_starts(self):
        events: list[str] = []
        with (
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(ValueError, match="max_request_body_size"),
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                client_storage=_storage(events),
                show_banner=False,
                max_request_body_size=0,
            )

        assert events == []
        uvicorn_mod.Server.assert_not_called()


@contextmanager
def harmless_signals():
    """Termination signals that do nothing while no server handles them.

    ``serve_http`` handles them only while it serves, and puts the previous
    handlers back afterwards. A test that sends one a moment too late must
    fail an assertion, not end the test run.
    """
    signals = [signal.SIGINT, signal.SIGTERM]
    previous = {sig: signal.signal(sig, lambda *_: None) for sig in signals}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _url_host(host: str) -> str:
    """``host`` as it goes into a URL: an IPv6 address in brackets."""
    return f"[{host}]" if ":" in host else host


@asynccontextmanager
async def serving(server: FastMCP, base_urls, auth_for=lambda _: None, **kwargs):
    """Run ``serve_http`` for real, on a free loopback port, in a task.

    Yields the base URL to reach it at and the running ``uvicorn.Server``.
    Leaving the block asks uvicorn to stop, unless the test stopped it
    already, and awaits ``serve_http``; its result is the task's.
    """
    created: list[uvicorn.Server] = []

    class CapturedServer(serve._Server):
        def __init__(self, config, **options):
            super().__init__(config, **options)
            created.append(self)

    config = {"log_level": "warning", **kwargs.pop("uvicorn_config", {})}
    host = kwargs.pop("host", "127.0.0.1")
    with patch.object(serve, "_Server", CapturedServer), harmless_signals():
        task = asyncio.create_task(
            serve.serve_http(
                server,
                base_urls,
                auth_for,
                host=host,
                port=0,
                show_banner=False,
                uvicorn_config=config,
                **kwargs,
            )
        )
        try:
            while not (created and created[0].started):
                if task.done():
                    task.result()
                    raise AssertionError("serve_http returned before it served")
                await asyncio.sleep(0.01)
            port = created[0].servers[0].sockets[0].getsockname()[1]
            yield f"http://{_url_host(host)}:{port}", created[0], task
        finally:
            if created:
                created[0].should_exit = True
            await asyncio.wait_for(task, timeout=30)


async def _served_app(server: FastMCP, base_urls, **kwargs):
    """The app ``serve_http`` hands to uvicorn, without starting uvicorn."""
    with fake_uvicorn() as uvicorn_mod:
        uvicorn_mod.Server.return_value.serve = AsyncMock()
        await serve.serve_http(
            server, base_urls, lambda _: None, show_banner=False, **kwargs
        )
    return uvicorn_mod.Config.call_args.args[0].app


async def _get(app, path: str, host: str):
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        return await client.get(path, headers={"Host": host})


GUARDED = {
    "host_origin_protection": True,
    "allowed_hosts": ["mcp.example.io", "mcp.example.com"],
}
"""FastMCP's Host/Origin guard in strict mode, admitting the two hostnames."""


class TestWrapApp:
    """A layer of the caller's in front of host routing and FastMCP's guard."""

    async def test_the_wrapper_answers_before_the_guard(self):
        """A health route in the wrapper answers a probe addressing the pod
        IP, which the guard refuses on every route inside the apps."""

        def with_livez(app):
            async def outer(scope, receive, send):
                if scope["type"] == "http" and scope["path"] == "/livez":
                    await send(
                        {"type": "http.response.start", "status": 200, "headers": []}
                    )
                    await send({"type": "http.response.body", "body": b"alive"})
                    return
                await app(scope, receive, send)

            return outer

        server = FastMCP(name="s")
        app = await _served_app(
            server, [PRIMARY, ALIAS], wrap_app=with_livez, **GUARDED
        )

        async with server._lifespan_manager(), running(app):
            probe = await _get(app, "/livez", "10.0.0.7")
            assert (probe.status_code, probe.text) == (200, "alive")
            refused = await _post_mcp(app, "10.0.0.7", _initialize_body())
            assert refused.status_code == 421
            served = await _post_mcp(app, "mcp.example.com", _initialize_body())
            assert served.status_code == 200, served.text

    async def test_the_wrapper_sees_rejected_requests_but_no_lifespan(self):
        seen: list[tuple[str, int | None]] = []

        def recording(app):
            async def outer(scope, receive, send):
                async def record(message):
                    if message["type"] == "http.response.start":
                        seen.append((scope["type"], message["status"]))
                    await send(message)

                if scope["type"] != "http":
                    seen.append((scope["type"], None))
                await app(scope, receive, record)

            return outer

        server = FastMCP(name="s")
        app = await _served_app(server, [PRIMARY, ALIAS], wrap_app=recording, **GUARDED)

        async with server._lifespan_manager(), running(app):
            await _post_mcp(app, "10.0.0.7", _initialize_body())
            await _post_mcp(app, "mcp.example.io", _initialize_body())

        assert seen == [("http", 421), ("http", 200)]

    async def test_a_wrapper_that_drops_lifespan_cannot_break_startup(self):
        def lifespan_blind(app):
            async def outer(scope, receive, send):
                if scope["type"] == "lifespan":
                    raise AssertionError("the wrapper must not receive lifespan")
                await app(scope, receive, send)

            return outer

        server = FastMCP(name="s")
        app = await _served_app(server, [PRIMARY, ALIAS], wrap_app=lifespan_blind)

        async with server._lifespan_manager(), running(app):
            for host in ("mcp.example.io", "mcp.example.com"):
                served = await _post_mcp(app, host, _initialize_body())
                assert served.status_code == 200, (host, served.text)

    async def test_the_wrapper_is_applied_once_around_the_whole_router(self):
        wrap_app = MagicMock(side_effect=lambda app: app)
        with patch.object(serve, "HostRouter") as router_cls:
            await _served_app(FastMCP(name="s"), [PRIMARY, ALIAS], wrap_app=wrap_app)

        wrap_app.assert_called_once_with(router_cls.return_value)

    async def test_without_a_wrapper_the_router_itself_is_served(self):
        with patch.object(serve, "HostRouter") as router_cls:
            app = await _served_app(FastMCP(name="s"), [PRIMARY, ALIAS])

        assert app is router_cls.return_value


class TestServingSettings:
    def test_unset_everything_is_the_default(self):
        assert ServingSettings.from_env({}) == ServingSettings(
            base_urls=(),
            max_request_body_bytes=1024 * 1024,
            shutdown_delay_seconds=0.0,
            shutdown_drain_seconds=25.0,
        )

    def test_values_from_the_environment(self):
        serving = ServingSettings.from_env(
            {
                "BASE_URLS": "https://mcp.example.io, https://mcp.example.com,\n",
                "MAX_REQUEST_BODY_BYTES": " 2048 ",
                "SHUTDOWN_DELAY_SECONDS": "7.5",
                "SHUTDOWN_DRAIN_SECONDS": "20",
            }
        )

        assert serving.base_urls == (PRIMARY, ALIAS)
        assert serving.max_request_body_bytes == 2048
        assert serving.shutdown_delay_seconds == 7.5
        assert serving.shutdown_drain_seconds == 20.0

    def test_it_reads_os_environ_by_default(self, monkeypatch):
        monkeypatch.setenv("BASE_URLS", PRIMARY)
        assert ServingSettings.from_env().base_urls == (PRIMARY,)

    @pytest.mark.parametrize(
        "base_urls",
        [
            "https://a.example.com,https://b.example.com",
            "https://a.example.com:8443/prefix",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
            "http://127.8.9.10",
            "http://[::1]:8000",
        ],
    )
    def test_accepted_base_urls(self, base_urls: str):
        serving = ServingSettings.from_env({"BASE_URLS": base_urls})
        assert ",".join(serving.base_urls) == base_urls

    @pytest.mark.parametrize(
        ("base_urls", "rule"),
        [
            ("http://a.example.com", "entry 1 must be an https:// URL"),
            ("http://192.0.2.1:8000", "entry 1 must be an https:// URL"),
            ("ftp://a.example.com", "entry 1 must be an https:// URL"),
            ("a.example.com", "entry 1 must be an absolute URL with a hostname"),
            ("https://", "entry 1 must be an absolute URL with a hostname"),
            ("https://user:pw@a.example.com", "entry 1 must not carry a user name"),
            ("https://a.example.com/?x=1", "entry 1 must not carry a query"),
            ("https://a.example.com/#top", "entry 1 must not carry a query"),
            ("https://a.example.com/?", "entry 1 must not carry a query"),
            ("https://a.example.com:port", "entry 1 is not a URL"),
            ("http://[::1", "entry 1 is not a URL"),
            (
                "https://a.example.com,https://A.example.com:8443",
                "entries 1 and 2 share a hostname",
            ),
        ],
    )
    def test_refused_base_urls(self, base_urls: str, rule: str):
        with pytest.raises(SettingsError) as refused:
            ServingSettings.from_env({"BASE_URLS": base_urls})

        (violation,) = refused.value.violations
        assert violation.name == "BASE_URLS"
        assert violation.rule.startswith(rule)
        assert violation.value is None

    def test_every_broken_entry_is_its_own_violation(self):
        with pytest.raises(SettingsError) as refused:
            ServingSettings.from_env(
                {
                    "BASE_URLS": (
                        "https://a.example.com,http://b.example.com,"
                        "https://user:hunter2@c.example.com,https://a.example.com/x"
                    )
                }
            )

        assert [violation.rule[:9] for violation in refused.value.violations] == [
            "entry 2 m",
            "entry 3 m",
            "entries 1",
        ]
        # A URL with a password in it is named by its position only.
        assert "hunter2" not in str(refused.value)
        assert "c.example.com" not in str(refused.value)

    @pytest.mark.parametrize(
        ("name", "raw"),
        [
            ("MAX_REQUEST_BODY_BYTES", "0"),
            ("MAX_REQUEST_BODY_BYTES", "1.5"),
            ("MAX_REQUEST_BODY_BYTES", "1 MiB"),
            ("SHUTDOWN_DELAY_SECONDS", "-0.1"),
            ("SHUTDOWN_DELAY_SECONDS", "inf"),
            ("SHUTDOWN_DELAY_SECONDS", "soon"),
            ("SHUTDOWN_DRAIN_SECONDS", "0"),
            ("SHUTDOWN_DRAIN_SECONDS", "nan"),
        ],
    )
    def test_refused_numbers(self, name: str, raw: str):
        with pytest.raises(SettingsError) as refused:
            ServingSettings.from_env({name: raw})

        (violation,) = refused.value.violations
        assert violation.name == name

    def test_construction_reports_every_violation_too(self):
        with pytest.raises(SettingsError) as refused:
            ServingSettings(
                base_urls=["http://a.example.com"],  # ty: ignore[invalid-argument-type]
                max_request_body_bytes=True,
                shutdown_delay_seconds=-1,
                shutdown_drain_seconds=0,
            )

        assert [violation.name for violation in refused.value.violations] == [
            "BASE_URLS",
            "MAX_REQUEST_BODY_BYTES",
            "SHUTDOWN_DELAY_SECONDS",
            "SHUTDOWN_DRAIN_SECONDS",
        ]

    def test_no_body_limit_of_its_own_by_direct_construction(self):
        assert (
            ServingSettings(max_request_body_bytes=None).max_request_body_bytes is None
        )

    def test_a_list_of_base_urls_becomes_a_tuple(self):
        serving = ServingSettings(base_urls=[PRIMARY])  # ty: ignore[invalid-argument-type]
        assert serving.base_urls == (PRIMARY,)
        assert hash(serving)


PRM_PATH = "/.well-known/oauth-protected-resource/mcp"


class TestTrustedProxies:
    async def test_uvicorns_own_proxy_handling_is_turned_off(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter") as router_cls,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                trusted_proxies="10.0.0.0/8",
            )

        assert uvicorn_mod.Config.call_args.kwargs["proxy_headers"] is False
        assert router_cls.call_args.kwargs["trusted_proxies"] == "10.0.0.0/8"

    async def test_without_it_uvicorns_defaults_are_untouched(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter") as router_cls,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(), [PRIMARY], lambda _: None, show_banner=False
            )

        assert "proxy_headers" not in uvicorn_mod.Config.call_args.kwargs
        assert router_cls.call_args.kwargs["trusted_proxies"] is None

    @pytest.mark.parametrize(
        "uvicorn_config",
        [
            {"forwarded_allow_ips": "*"},
            {"proxy_headers": True},
            {"proxy_headers": False},
        ],
    )
    async def test_two_places_deciding_trust_are_refused(self, uvicorn_config):
        events: list[str] = []
        with (
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(ValueError, match="trusted_proxies cannot be combined"),
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                client_storage=_storage(events),
                show_banner=False,
                trusted_proxies=["10.0.0.7"],
                uvicorn_config=uvicorn_config,
            )

        assert events == []
        uvicorn_mod.Server.assert_not_called()

    async def test_an_entry_that_is_no_address_is_refused_before_anything_starts(self):
        auth_for = MagicMock(return_value=None)
        with (
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(ValueError, match="trusted_proxies entry"),
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                auth_for,
                show_banner=False,
                trusted_proxies=["proxy.example.com"],
            )

        auth_for.assert_not_called()
        uvicorn_mod.Server.assert_not_called()

    @pytest.mark.parametrize(
        ("trusted_proxies", "identity"),
        [(["127.0.0.1"], ALIAS), (["192.0.2.1"], PRIMARY)],
    )
    async def test_through_a_real_server_only_a_trusted_peer_is_believed(
        self, trusted_proxies, identity
    ):
        """Over a real socket the peer is the test client on 127.0.0.1."""
        async with (
            serving(
                FastMCP(name="s"),
                [PRIMARY, ALIAS],
                lambda base_url: InMemoryOAuthProvider(base_url=base_url),
                trusted_proxies=trusted_proxies,
            ) as (url, _, _),
            httpx2.AsyncClient(base_url=url) as client,
        ):
            response = await client.get(
                PRM_PATH,
                headers={"Host": "10.0.0.7", "X-Forwarded-Host": "mcp.example.com"},
            )

        assert response.json()["resource"] == f"{identity}/mcp"


class TestStrictHosts:
    async def test_the_option_reaches_the_router(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter") as router_cls,
            fake_uvicorn() as uvicorn_mod,
        ):
            uvicorn_mod.Server.return_value.serve = AsyncMock()
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                strict_hosts=True,
            )
            assert router_cls.call_args.kwargs["strict_hosts"] is True

            await serve.serve_http(
                _fake_server(), [PRIMARY], lambda _: None, show_banner=False
            )
            assert router_cls.call_args.kwargs["strict_hosts"] is False

    async def test_localhost_is_refused_although_the_guard_would_admit_it(self):
        async def asked_at_localhost(**kwargs):
            server = FastMCP(name="s")
            app = await _served_app(server, [PRIMARY, ALIAS], **GUARDED, **kwargs)
            async with server._lifespan_manager(), running(app):
                return await _post_mcp(app, "localhost", _initialize_body())

        assert (await asked_at_localhost()).status_code == 200
        assert (await asked_at_localhost(strict_hosts=True)).status_code == 421

    async def test_a_health_route_in_the_wrapper_still_answers_the_pod_ip(self):
        """The recommended setup on Kubernetes: strict hosts, and the probes
        answered in front of the router."""

        def with_livez(app):
            async def outer(scope, receive, send):
                if scope["type"] == "http" and scope["path"] == "/livez":
                    await send(
                        {"type": "http.response.start", "status": 200, "headers": []}
                    )
                    await send({"type": "http.response.body", "body": b"alive"})
                    return
                await app(scope, receive, send)

            return outer

        app = await _served_app(
            FastMCP(name="s"), [PRIMARY], strict_hosts=True, wrap_app=with_livez
        )

        assert (await _get(app, "/livez", "10.0.0.7")).status_code == 200
        assert (await _get(app, "/mcp", "10.0.0.7")).status_code == 421


MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _tool_call(name: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": {}},
    }


class Held:
    """A server with a tool that blocks until the test releases it."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.server = FastMCP(name="s")

        @self.server.tool()
        async def hold() -> str:
            self.entered.set()
            await self.release.wait()
            return "released"

        @self.server.tool()
        def ping() -> str:
            return "pong"

    @asynccontextmanager
    async def serving(self, **kwargs):
        """Stateless and answering in JSON: one request is one HTTP exchange,
        with no event stream left open that would count as a request."""
        async with serving(
            self.server, [PRIMARY], stateless_http=True, json_response=True, **kwargs
        ) as running_server:
            yield running_server

    async def call(self, url: str, tool: str) -> httpx2.Response:
        async with httpx2.AsyncClient(base_url=url, timeout=30) as client:
            return await client.post("/mcp", headers=MCP_HEADERS, json=_tool_call(tool))

    async def held_call(self, url: str) -> asyncio.Task:
        """Start a call of the blocking tool and wait until the tool runs."""
        task = asyncio.create_task(self.call(url, "hold"))
        await asyncio.wait_for(self.entered.wait(), timeout=30)
        return task


async def _until_refused(url: str) -> None:
    """Return once the server no longer accepts connections."""
    port = int(url.rsplit(":", 1)[1])
    while True:
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            return
        writer.close()
        await asyncio.sleep(0.01)


TERMINATION_SIGNALS = [signal.SIGTERM, signal.SIGINT]


@pytest.fixture
def no_stale_stream_watcher():
    """Forget the shutdown watcher sse-starlette believes to be running.

    It keeps one per thread and starts none while it takes one to be
    running. A watcher whose event loop was closed under it -- as an old
    pytest-asyncio closes the loop of an earlier test, without cancelling its
    tasks -- never says it stopped, and no stream on a later loop would hear
    of a shutdown. A process that serves has one loop and never gets there.
    """
    state = getattr(sse_starlette.sse, "_thread_state", None)
    if state is not None:
        vars(state).pop("shutdown_state", None)


class TestGracefulShutdown:
    """Driven by real signals and by a tool the test releases, never by time:
    a delay or drain period is either far longer than the test or the thing
    the test waits to end."""

    @pytest.mark.parametrize("sig", TERMINATION_SIGNALS)
    async def test_during_the_delay_new_requests_are_served(self, sig):
        held = Held()
        requested: list[int] = []
        called = asyncio.Event()

        def on_shutdown_requested(received: int) -> None:
            requested.append(received)
            called.set()

        async with held.serving(
            shutdown_delay=3600, on_shutdown_requested=on_shutdown_requested
        ) as (url, _, task):
            signal.raise_signal(sig)
            await asyncio.wait_for(called.wait(), timeout=30)
            assert requested == [sig]

            served = await held.call(url, "ping")
            assert served.status_code == 200
            assert "pong" in served.text

            signal.raise_signal(sig)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=sig, cancelled_requests=0, forced=True
        )

    async def test_without_a_delay_the_listener_closes_and_requests_finish(self):
        held = Held()
        async with held.serving(drain_timeout=3600) as (url, _, task):
            call = await held.held_call(url)

            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(_until_refused(url), timeout=30)
            assert not call.done()

            held.release.set()
            response = await asyncio.wait_for(call, timeout=30)
            assert response.status_code == 200
            assert "released" in response.text
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=signal.SIGTERM, cancelled_requests=0, forced=False
        )

    async def test_a_request_outlasting_the_drain_period_is_cancelled_and_counted(
        self, caplog
    ):
        held = Held()
        with caplog.at_level("WARNING", logger="fastmcp_seaworthy.serve"):
            async with held.serving(drain_timeout=0.05) as (url, _, task):
                call = await held.held_call(url)

                signal.raise_signal(signal.SIGTERM)
                outcome = await asyncio.wait_for(task, timeout=30)
                await asyncio.wait([call], timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=signal.SIGTERM, cancelled_requests=1, forced=False
        )
        assert not held.release.is_set()
        # Logged once, as a number: nothing of the request.
        (record,) = [r for r in caplog.records if r.name == "fastmcp_seaworthy.serve"]
        assert record.getMessage() == (
            "Cancelled 1 request(s) still running at the end of the shutdown"
        )

    @pytest.mark.parametrize("first", TERMINATION_SIGNALS)
    @pytest.mark.parametrize("second", TERMINATION_SIGNALS)
    async def test_a_second_signal_during_the_drain_forces_the_end(self, first, second):
        held = Held()
        async with held.serving(drain_timeout=3600) as (url, _, task):
            call = await held.held_call(url)

            signal.raise_signal(first)
            await asyncio.wait_for(_until_refused(url), timeout=30)
            signal.raise_signal(second)
            outcome = await asyncio.wait_for(task, timeout=30)
            # Serving ended at once; the process would exit now and take the
            # connection with it. Here the client is told to stop waiting.
            call.cancel()
            await asyncio.wait([call])

        assert outcome == serve.ServeOutcome(
            signal=first, cancelled_requests=1, forced=True
        )

    @pytest.mark.parametrize("first", TERMINATION_SIGNALS)
    @pytest.mark.parametrize("second", TERMINATION_SIGNALS)
    async def test_a_second_signal_during_the_delay_forces_the_end(self, first, second):
        held = Held()
        called = asyncio.Event()
        async with held.serving(
            shutdown_delay=3600, on_shutdown_requested=lambda _: called.set()
        ) as (_, _, task):
            signal.raise_signal(first)
            await asyncio.wait_for(called.wait(), timeout=30)
            signal.raise_signal(second)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=first, forced=True)

    @pytest.mark.usefixtures("no_stale_stream_watcher")
    async def test_an_open_event_stream_does_not_hold_up_the_shutdown(self):
        """With sessions, a client keeps a GET stream open for as long as it
        is connected. It is ended once the listener closes, by sse-starlette,
        which finds the server through its signal handler; otherwise every
        shutdown would last the whole drain period and report a cancellation."""
        session = {"mcp-protocol-version": "2025-06-18"}
        async with (
            serving(FastMCP(name="s"), [PRIMARY], drain_timeout=3600) as (url, _, task),
            httpx2.AsyncClient(base_url=url, timeout=30) as client,
        ):
            initialized = await client.post(
                "/mcp", headers=MCP_HEADERS, content=_initialize_body()
            )
            session["mcp-session-id"] = initialized.headers["mcp-session-id"]
            await client.post(
                "/mcp",
                headers={**MCP_HEADERS, **session},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            async with client.stream(
                "GET", "/mcp", headers={**session, "Accept": "text/event-stream"}
            ) as stream:
                assert stream.status_code == 200

                signal.raise_signal(signal.SIGTERM)
                outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM)

    async def test_a_forced_end_drops_a_connection_accepted_after_the_signal(self):
        """During the delay the listener is open until uvicorn notices the
        forced exit; a request arriving in between must not be waited for."""
        held = Held()
        called = asyncio.Event()
        late: list[asyncio.Task] = []
        async with held.serving(
            shutdown_delay=3600,
            drain_timeout=3600,
            on_shutdown_requested=lambda _: called.set(),
        ) as (url, server, task):
            shutdown = server.shutdown

            async def a_request_arrives_first(sockets=None):
                # Until the tool runs, or the connection is dropped before.
                call = asyncio.create_task(held.call(url, "hold"))
                entered = asyncio.create_task(held.entered.wait())
                await asyncio.wait(
                    [call, entered], return_when=asyncio.FIRST_COMPLETED, timeout=30
                )
                entered.cancel()
                late.append(call)
                await shutdown(sockets)

            server.shutdown = a_request_arrives_first
            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(called.wait(), timeout=30)
            signal.raise_signal(signal.SIGTERM)
            outcome = await asyncio.wait_for(task, timeout=30)
            await asyncio.wait(late)

        assert outcome.forced
        assert late[0].exception() is not None

    async def test_a_second_signal_ends_the_wait_for_a_callback_that_hangs(self):
        held = Held()
        called = asyncio.Event()

        async def never_returns(_: int) -> None:
            called.set()
            await asyncio.Event().wait()

        async with held.serving(on_shutdown_requested=never_returns) as (_, _, task):
            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(called.wait(), timeout=30)
            signal.raise_signal(signal.SIGTERM)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM, forced=True)

    async def test_an_awaitable_callback_is_awaited_before_anything_closes(self):
        held = Held()
        entered, proceed = asyncio.Event(), asyncio.Event()

        async def on_shutdown_requested(_: int) -> None:
            entered.set()
            await proceed.wait()

        async with held.serving(on_shutdown_requested=on_shutdown_requested) as (
            url,
            _,
            task,
        ):
            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(entered.wait(), timeout=30)
            # Still open: the callback has not returned.
            assert (await held.call(url, "ping")).status_code == 200

            proceed.set()
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM)

    async def test_a_failing_callback_is_logged_and_the_shutdown_goes_on(self, caplog):
        held = Held()

        def on_shutdown_requested(_: int) -> None:
            raise RuntimeError("readiness flag is stuck")

        with caplog.at_level("ERROR", logger="fastmcp_seaworthy.serve"):
            async with held.serving(on_shutdown_requested=on_shutdown_requested) as (
                _,
                _,
                task,
            ):
                signal.raise_signal(signal.SIGTERM)
                outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM)
        assert "on_shutdown_requested failed" in caplog.text
        assert "readiness flag is stuck" in caplog.text

    async def test_stopping_without_a_signal_reports_none(self):
        held = Held()
        async with held.serving() as (_, server, task):
            server.should_exit = True
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=None, cancelled_requests=0, forced=False
        )

    async def test_the_drain_period_reaches_uvicorn(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
        ):
            await serve.serve_http(
                _fake_server(), [PRIMARY], lambda _: None, show_banner=False
            )
            assert uvicorn_mod.Config.call_args.kwargs["timeout_graceful_shutdown"] == 2

            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                drain_timeout=25,
                shutdown_delay=5,
                on_shutdown_requested=print,
            )
            assert (
                uvicorn_mod.Config.call_args.kwargs["timeout_graceful_shutdown"] == 25
            )
            assert uvicorn_mod.Server.call_args.kwargs == {
                "on_shutdown_requested": print,
                "on_started": None,
                "shutdown_delay": 5,
            }

    @pytest.mark.parametrize(
        ("kwargs", "named"),
        [
            ({"shutdown_delay": -1}, "shutdown_delay"),
            ({"shutdown_delay": float("inf")}, "shutdown_delay"),
            ({"shutdown_delay": True}, "shutdown_delay"),
            ({"drain_timeout": 0}, "drain_timeout"),
            ({"drain_timeout": float("nan")}, "drain_timeout"),
            (
                {
                    "drain_timeout": 5,
                    "uvicorn_config": {"timeout_graceful_shutdown": 9},
                },
                "drain_timeout cannot be combined with timeout_graceful_shutdown",
            ),
        ],
    )
    async def test_invalid_shutdown_arguments_are_refused_before_anything_starts(
        self, kwargs, named
    ):
        events: list[str] = []
        with (
            fake_uvicorn() as uvicorn_mod,
            pytest.raises(ValueError, match=named),
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                client_storage=_storage(events),
                show_banner=False,
                **kwargs,
            )

        assert events == []
        uvicorn_mod.Server.assert_not_called()


def _ipv6_loopback() -> bool:
    """Whether this host can bind to ``::1``."""
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


@asynccontextmanager
async def _broken_lifespan(entered: list[str]):
    entered.append("lifespan")
    raise RuntimeError("session manager unavailable")
    yield


class TestOnStarted:
    """``on_started`` runs once the app's lifespan has started and the
    listener is bound, and never when either fails. Driven by what the
    callback sees and by the outcome, never by time."""

    async def test_it_is_called_once_with_the_bound_address(self):
        held = Held()
        calls: list[Sequence[tuple[str, int]]] = []
        async with held.serving(on_started=calls.append) as (url, server, task):
            server.should_exit = True
            outcome = await asyncio.wait_for(task, timeout=30)

        port = int(url.rsplit(":", 1)[1])
        assert port != 0
        assert calls == [(("127.0.0.1", port),)]
        assert outcome == serve.ServeOutcome()

    @pytest.mark.skipif(not _ipv6_loopback(), reason="no IPv6 loopback")
    async def test_an_ipv6_address_is_reported_as_host_and_port(self):
        held = Held()
        calls: list[Sequence[tuple[str, int]]] = []
        async with held.serving(host="::1", on_started=calls.append) as (url, _, _):
            port = int(url.rsplit(":", 1)[1])
            assert (await held.call(url, "ping")).status_code == 200

        assert calls == [(("::1", port),)]

    async def test_an_awaitable_callback_can_already_reach_the_server(self):
        """Awaited before serving goes on: the lifespan has started and the
        address it is given accepts requests."""
        held = Held()
        responses: list[httpx2.Response] = []
        returned = asyncio.Event()

        async def on_started(addresses: Sequence[tuple[str, int]]) -> None:
            ((host, port),) = addresses
            responses.append(await held.call(f"http://{host}:{port}", "ping"))
            returned.set()

        async with held.serving(on_started=on_started) as (_, server, task):
            await asyncio.wait_for(returned.wait(), timeout=30)
            server.should_exit = True
            await asyncio.wait_for(task, timeout=30)

        (response,) = responses
        assert response.status_code == 200
        assert "pong" in response.text

    async def test_a_failing_callback_is_logged_and_serving_goes_on(self, caplog):
        held = Held()

        def on_started(_: Sequence[tuple[str, int]]) -> None:
            raise RuntimeError("started record not written")

        with caplog.at_level("ERROR", logger="fastmcp_seaworthy.serve"):
            async with held.serving(on_started=on_started) as (url, server, task):
                assert (await held.call(url, "ping")).status_code == 200
                server.should_exit = True
                outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome()
        assert "on_started failed" in caplog.text
        assert "started record not written" in caplog.text

    async def test_a_failing_awaitable_callback_is_logged_too(self, caplog):
        held = Held()

        async def on_started(_: Sequence[tuple[str, int]]) -> None:
            await asyncio.sleep(0)
            raise RuntimeError("started record not written")

        with caplog.at_level("ERROR", logger="fastmcp_seaworthy.serve"):
            async with held.serving(on_started=on_started) as (url, server, task):
                assert (await held.call(url, "ping")).status_code == 200
                server.should_exit = True
                outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome()
        assert "on_started failed" in caplog.text
        assert "started record not written" in caplog.text

    async def test_a_second_signal_ends_the_wait_for_a_callback_that_hangs(self):
        held = Held()
        entered, requested = asyncio.Event(), asyncio.Event()

        async def never_returns(_: Sequence[tuple[str, int]]) -> None:
            entered.set()
            await asyncio.Event().wait()

        async with held.serving(
            on_started=never_returns, on_shutdown_requested=lambda _: requested.set()
        ) as (_, _, task):
            await asyncio.wait_for(entered.wait(), timeout=30)
            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(requested.wait(), timeout=30)
            signal.raise_signal(signal.SIGTERM)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM, forced=True)

    async def test_it_is_not_called_when_the_port_is_taken(self):
        calls: list[Sequence[tuple[str, int]]] = []
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            with harmless_signals(), pytest.raises(SystemExit):
                await serve.serve_http(
                    FastMCP(name="s"),
                    [PRIMARY],
                    lambda _: None,
                    host="127.0.0.1",
                    port=taken.getsockname()[1],
                    show_banner=False,
                    uvicorn_config={"log_level": "critical"},
                    on_started=calls.append,
                )

        assert calls == []

    async def test_it_is_not_called_when_the_lifespan_fails(self):
        calls: list[Sequence[tuple[str, int]]] = []
        entered: list[str] = []
        build_app = serve.build_app

        def with_a_broken_child(*args, **kwargs):
            app = build_app(*args, **kwargs)
            child: Any = getattr(app, "_children")[0]  # noqa: B009
            child.router.lifespan_context = lambda _: _broken_lifespan(entered)
            return app

        # uvicorn up to 0.40 at least returns without serving; newer
        # releases exit. Neither sets ``started``.
        outcomes: list[serve.ServeOutcome] = []
        with (
            patch.object(serve, "build_app", with_a_broken_child),
            harmless_signals(),
            suppress(SystemExit),
        ):
            outcome = await serve.serve_http(
                FastMCP(name="s"),
                [PRIMARY],
                lambda _: None,
                host="127.0.0.1",
                port=0,
                show_banner=False,
                uvicorn_config={"log_level": "critical"},
                on_started=calls.append,
            )
            outcomes.append(outcome)

        assert entered == ["lifespan"]
        assert calls == []
        assert all(not outcome.started for outcome in outcomes)

    async def test_the_callback_reaches_uvicorn(self):
        with (
            patch.object(serve, "create_streamable_http_app"),
            patch.object(serve, "HostRouter"),
            fake_uvicorn() as uvicorn_mod,
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY],
                lambda _: None,
                show_banner=False,
                on_started=print,
            )

        assert uvicorn_mod.Server.call_args.kwargs["on_started"] is print


class SignalledEarly:
    """``serve_http`` for real, with a termination signal raised before
    serving begins: as uvicorn's startup is entered, or while the app's
    lifespan starts. Records what a test asserts on: the server, whether
    uvicorn's main loop ever ticked, and when the first hostname's app
    started and stopped."""

    BEFORE = "before the startup"
    DURING = "during the startup"

    def __init__(self, when: str, sig: int = signal.SIGTERM) -> None:
        self.when = when
        self.sig = sig
        self.created: list[serve._Server] = []
        self.ticks: list[int] = []
        self.lifespan: list[str] = []

    @property
    def server(self) -> serve._Server:
        (server,) = self.created
        return server

    @asynccontextmanager
    async def serving(self, **kwargs):
        """Yields the task running ``serve_http``. Leaving the block awaits
        it, forcing the end first if a test left it waiting."""
        recorder = self
        build_app = serve.build_app

        class Early(serve._Server):
            def __init__(self, config, **options):
                super().__init__(config, **options)
                recorder.created.append(self)

            async def startup(self, sockets=None):
                if recorder.when == SignalledEarly.BEFORE:
                    signal.raise_signal(recorder.sig)
                await super().startup(sockets)

            async def on_tick(self, counter: int) -> bool:
                recorder.ticks.append(counter)
                return await super().on_tick(counter)

        def signalled_in_the_lifespan(*args, **kw):
            app = build_app(*args, **kw)
            recorder.lifespan = _counting_lifespans(app)
            child: Any = getattr(app, "_children")[0]  # noqa: B009
            original = child.router.lifespan_context

            def lifespan(inner):
                if recorder.when == SignalledEarly.DURING:
                    signal.raise_signal(recorder.sig)
                return original(inner)

            child.router.lifespan_context = lifespan
            return app

        config = {"log_level": "warning", **kwargs.pop("uvicorn_config", {})}
        with (
            patch.object(serve, "_Server", Early),
            patch.object(serve, "build_app", signalled_in_the_lifespan),
            harmless_signals(),
        ):
            task = asyncio.create_task(
                serve.serve_http(
                    FastMCP(name="s"),
                    [PRIMARY],
                    lambda _: None,
                    host="127.0.0.1",
                    port=0,
                    show_banner=False,
                    uvicorn_config=config,
                    **kwargs,
                )
            )
            try:
                yield task
            finally:
                if not task.done():
                    signal.raise_signal(signal.SIGTERM)
                await asyncio.wait_for(task, timeout=30)


EARLY = [SignalledEarly.BEFORE, SignalledEarly.DURING]


class TestSignalBeforeServing:
    """A first termination signal that arrives before serving began -- before
    uvicorn's startup has set ``started`` -- ends the run without serving,
    whatever the ``shutdown_delay``. Driven by real signals raised at a fixed
    point of the startup and by what the callbacks see, never by time: a
    delay is far longer than the test."""

    @pytest.mark.parametrize("sig", TERMINATION_SIGNALS)
    @pytest.mark.parametrize("shutdown_delay", [0, 3600])
    async def test_before_the_startup_nothing_starts_and_nothing_is_bound(
        self, sig, shutdown_delay
    ):
        early = SignalledEarly(SignalledEarly.BEFORE, sig)
        requested: list[int] = []
        started: list[Sequence[tuple[str, int]]] = []
        async with early.serving(
            shutdown_delay=shutdown_delay,
            on_shutdown_requested=requested.append,
            on_started=started.append,
        ) as task:
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=sig, started=False)
        assert requested == [sig]
        assert started == []
        assert early.lifespan == []
        assert not early.server.started
        assert not hasattr(early.server, "servers")
        assert early.ticks == []

    @pytest.mark.parametrize("sig", TERMINATION_SIGNALS)
    @pytest.mark.parametrize("shutdown_delay", [0, 3600])
    async def test_during_the_startup_the_listener_closes_before_the_main_loop(
        self, sig, shutdown_delay
    ):
        """uvicorn binds once the lifespan has started, and nothing public
        stops it then; the listener is closed again before serving begins,
        and the app's lifespan is shut down as after any run."""
        early = SignalledEarly(SignalledEarly.DURING, sig)
        requested: list[int] = []
        started: list[Sequence[tuple[str, int]]] = []
        async with early.serving(
            shutdown_delay=shutdown_delay,
            on_shutdown_requested=requested.append,
            on_started=started.append,
        ) as task:
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=sig, started=False)
        assert requested == [sig]
        assert started == []
        assert early.lifespan == ["start 0", "stop 0"]
        assert not any(server.is_serving() for server in early.server.servers)
        assert early.ticks == []

    @pytest.mark.parametrize("when", EARLY)
    async def test_an_awaitable_callback_is_awaited_before_it_returns(self, when):
        early = SignalledEarly(when)
        entered, proceed = asyncio.Event(), asyncio.Event()
        returned: list[str] = []

        async def on_shutdown_requested(_: int) -> None:
            entered.set()
            await proceed.wait()
            returned.append("callback")

        async with early.serving(
            shutdown_delay=3600, on_shutdown_requested=on_shutdown_requested
        ) as task:
            await asyncio.wait_for(entered.wait(), timeout=30)
            assert not task.done()
            assert early.ticks == []

            proceed.set()
            outcome = await asyncio.wait_for(task, timeout=30)

        assert returned == ["callback"]
        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM, started=False)
        assert early.ticks == []

    async def test_during_the_startup_nothing_is_served_while_the_callback_runs(
        self,
    ):
        """The listener uvicorn binds after the signal is closed before the
        callback is waited for, not once it has returned."""
        early = SignalledEarly(SignalledEarly.DURING)
        entered, proceed = asyncio.Event(), asyncio.Event()

        async def on_shutdown_requested(_: int) -> None:
            entered.set()
            await proceed.wait()

        async with early.serving(on_shutdown_requested=on_shutdown_requested) as task:
            await asyncio.wait_for(entered.wait(), timeout=30)
            while not early.server.started:
                assert not task.done()
                await asyncio.sleep(0.01)
            assert not any(server.is_serving() for server in early.server.servers)
            assert not task.done()

            proceed.set()
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(signal=signal.SIGTERM, started=False)

    @pytest.mark.parametrize("when", EARLY)
    @pytest.mark.parametrize("second", TERMINATION_SIGNALS)
    async def test_a_second_signal_ends_the_wait_for_a_callback_that_hangs(
        self, when, second
    ):
        early = SignalledEarly(when)
        called = asyncio.Event()

        async def never_returns(_: int) -> None:
            called.set()
            await asyncio.Event().wait()

        async with early.serving(
            shutdown_delay=3600, on_shutdown_requested=never_returns
        ) as task:
            await asyncio.wait_for(called.wait(), timeout=30)
            signal.raise_signal(second)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=signal.SIGTERM, forced=True, started=False
        )
        assert early.ticks == []

    async def test_a_signal_while_on_started_runs_keeps_the_delay(self):
        """``started`` is set before ``on_started`` is called: serving has
        begun, so the shutdown goes as after any later signal."""
        held = Held()
        entered, proceed, requested = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def on_started(_: Sequence[tuple[str, int]]) -> None:
            entered.set()
            await proceed.wait()

        async with held.serving(
            shutdown_delay=3600,
            on_started=on_started,
            on_shutdown_requested=lambda _: requested.set(),
        ) as (url, _, task):
            await asyncio.wait_for(entered.wait(), timeout=30)
            signal.raise_signal(signal.SIGTERM)
            await asyncio.wait_for(requested.wait(), timeout=30)
            proceed.set()

            served = await held.call(url, "ping")
            assert served.status_code == 200

            signal.raise_signal(signal.SIGTERM)
            outcome = await asyncio.wait_for(task, timeout=30)

        assert outcome == serve.ServeOutcome(
            signal=signal.SIGTERM, forced=True, started=True
        )

    def test_an_outcome_built_without_started_is_a_server_that_served(self):
        """The field came after the others, with a default that keeps an
        outcome built or compared the way it was before."""
        assert serve.ServeOutcome().started is True
        assert serve.ServeOutcome(signal.SIGTERM, 1, True) == serve.ServeOutcome(
            signal=signal.SIGTERM, cancelled_requests=1, forced=True, started=True
        )
        assert serve.ServeOutcome(started=False) != serve.ServeOutcome()


SERVING_ONLY = {
    "client_storage",
    "show_banner",
    "host",
    "port",
    "log_level",
    "uvicorn_config",
    "stateless",
    "on_shutdown_requested",
    "on_started",
    "shutdown_delay",
    "drain_timeout",
}
"""The keywords of ``serve_http`` that say how to serve, not what the app is."""


async def _call_ping(app, host: str) -> httpx2.Response:
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        return await client.post(
            "/mcp", headers={**MCP_HEADERS, "Host": host}, json=_tool_call("ping")
        )


def _counting_lifespans(app) -> list[str]:
    """Record when each child app of the router in ``app`` starts and stops."""
    events: list[str] = []
    router = getattr(app, "_router", app)
    for index, child in enumerate(router._children):
        # ``lifespan`` is a read-only view of the Starlette router's context.
        original = child.router.lifespan_context

        def lifespan(inner, original=original, index=index):
            @asynccontextmanager
            async def counted():
                async with original(inner):
                    events.append(f"start {index}")
                    try:
                        yield
                    finally:
                        events.append(f"stop {index}")

            return counted()

        child.router.lifespan_context = lifespan
    return events


def _leaves(error: BaseException) -> list[BaseException]:
    """The errors inside ``error``, exception groups taken apart."""
    if isinstance(error, BaseExceptionGroup):
        return [leaf for inner in error.exceptions for leaf in _leaves(inner)]
    return [error]


class TestBuildApp:
    def test_it_takes_every_app_shaping_keyword_of_serve_http(self):
        """Neither may gain a keyword the other lacks, or the in-process app
        stops being the served one."""
        build = inspect.signature(serve.build_app).parameters
        served = inspect.signature(serve.serve_http).parameters

        assert set(build) <= set(served)
        assert set(served) - set(build) == SERVING_ONLY
        for name, parameter in build.items():
            assert parameter.kind == served[name].kind, name
            assert parameter.default == served[name].default, name
            assert parameter.annotation == served[name].annotation, name

    def test_it_is_what_serve_http_builds(self):
        with patch.object(serve, "build_host_router") as build_router:
            app = serve.build_app(
                FastMCP(name="s"), [PRIMARY], lambda _: None, strict_hosts=True
            )

        assert app is build_router.return_value
        assert build_router.call_args.kwargs["strict_hosts"] is True

    async def test_serve_http_serves_the_app_from_build_app(self):
        wrap_app = MagicMock()
        with (
            patch.object(serve, "build_app") as build_app,
            fake_uvicorn() as uvicorn_mod,
        ):
            await serve.serve_http(
                _fake_server(),
                [PRIMARY, ALIAS],
                lambda _: None,
                show_banner=False,
                path="/custom",
                max_request_body_size=1024,
                trusted_proxies="10.0.0.0/8",
                strict_hosts=True,
                wrap_app=wrap_app,
                stateless=True,
            )

        assert uvicorn_mod.Config.call_args.args[0].app is build_app.return_value
        assert build_app.call_args.kwargs == {
            "path": "/custom",
            "json_response": None,
            "stateless_http": True,
            "middleware": None,
            "host_origin_protection": None,
            "allowed_hosts": None,
            "allowed_origins": None,
            "session_idle_timeout": None,
            "max_request_body_size": 1024,
            "trusted_proxies": "10.0.0.0/8",
            "strict_hosts": True,
            "wrap_app": wrap_app,
        }

    def test_it_is_exported_from_the_package(self):
        import fastmcp_seaworthy

        assert fastmcp_seaworthy.build_app is serve.build_app
        assert fastmcp_seaworthy.running_app is serve.running_app


class TestRunningApp:
    """The served app in-process: no uvicorn, no port, no private FastMCP API
    in the caller."""

    async def test_a_tool_is_called_on_every_hostname(self):
        server = Held().server
        app = serve.build_app(
            server,
            [PRIMARY, ALIAS],
            lambda _: None,
            stateless_http=True,
            json_response=True,
        )
        lifespans = _counting_lifespans(app)

        async with serve.running_app(server, app) as running_app:
            assert running_app is app
            assert lifespans == ["start 0", "start 1"]
            for host in ("mcp.example.io", "mcp.example.com"):
                response = await _call_ping(app, host)
                assert response.status_code == 200, (host, response.text)
                assert "pong" in response.text

        assert lifespans == ["start 0", "start 1", "stop 1", "stop 0"]

    async def test_the_server_lifespan_runs_once_around_the_apps(self):
        events: list[str] = []

        @asynccontextmanager
        async def lifespan(_server):
            events.append("server start")
            try:
                yield {}
            finally:
                events.append("server stop")

        server = FastMCP(name="s", lifespan=lifespan)
        app = serve.build_app(server, [PRIMARY, ALIAS], lambda _: None)
        events_of_apps = _counting_lifespans(app)

        async with serve.running_app(server, app):
            assert events == ["server start"]
            assert events_of_apps == ["start 0", "start 1"]
        assert events == ["server start", "server stop"]

    async def test_the_app_can_be_run_again_after_it_stopped(self):
        server = Held().server
        app = serve.build_app(
            server, [PRIMARY], lambda _: None, stateless_http=True, json_response=True
        )

        for _ in range(2):
            async with serve.running_app(server, app):
                assert (await _call_ping(app, "mcp.example.io")).status_code == 200

    async def test_the_in_process_app_has_the_body_limit(self):
        server = FastMCP(name="s")
        app = serve.build_app(
            server, [PRIMARY], lambda _: None, max_request_body_size=1024
        )

        async with serve.running_app(server, app):
            too_large = await _post_mcp(
                app, "mcp.example.io", _initialize_body(padding=2048)
            )

        assert too_large.status_code == 413

    async def test_the_in_process_app_has_the_outer_wrapper(self):
        def with_livez(app):
            async def outer(scope, receive, send):
                if scope["type"] == "http" and scope["path"] == "/livez":
                    await send(
                        {"type": "http.response.start", "status": 200, "headers": []}
                    )
                    await send({"type": "http.response.body", "body": b"alive"})
                    return
                await app(scope, receive, send)

            return outer

        server = FastMCP(name="s")
        app = serve.build_app(server, [PRIMARY], lambda _: None, wrap_app=with_livez)

        # Lifespan goes to the router although the wrapper never hands it on.
        async with serve.running_app(server, app):
            assert (await _get(app, "/livez", "10.0.0.7")).text == "alive"
            served = await _post_mcp(app, "mcp.example.io", _initialize_body())
            assert served.status_code == 200, served.text

    async def test_the_in_process_app_honours_a_trusted_proxy(self):
        server = FastMCP(name="s")
        app = serve.build_app(
            server,
            [PRIMARY, ALIAS],
            lambda base_url: InMemoryOAuthProvider(base_url=base_url),
            trusted_proxies=["192.0.2.10"],
        )

        async def resource(peer: str) -> str:
            transport = httpx2.ASGITransport(app=app, client=(peer, 40000))
            async with httpx2.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                response = await client.get(
                    PRM_PATH,
                    headers={"Host": "10.0.0.7", "X-Forwarded-Host": "mcp.example.com"},
                )
            return response.json()["resource"]

        async with serve.running_app(server, app):
            assert await resource("192.0.2.10") == f"{ALIAS}/mcp"
            assert await resource("198.51.100.9") == f"{PRIMARY}/mcp"

    async def test_the_in_process_app_has_strict_hosts(self):
        server = FastMCP(name="s")
        app = serve.build_app(server, [PRIMARY], lambda _: None, strict_hosts=True)

        async with serve.running_app(server, app):
            assert (await _get(app, "/mcp", "localhost")).status_code == 421

    async def test_a_failing_child_startup_raises_and_leaves_nothing_open(self):
        events: list[str] = []
        server = FastMCP(name="s")
        app = serve.build_app(server, [PRIMARY, ALIAS], lambda _: None)
        lifespans = _counting_lifespans(app)

        @asynccontextmanager
        async def broken():
            raise RuntimeError("session manager unavailable")
            yield

        second_child: Any = getattr(app, "_children")[1]  # noqa: B009
        second_child.router.lifespan_context = lambda _: broken()

        with pytest.raises(Exception) as failed:
            async with serve.running_app(server, app, client_storage=_storage(events)):
                raise AssertionError("the block must not run")

        # The first child's session manager, already started, unwinds through
        # its task group, which wraps the error in an exception group.
        assert [str(error) for error in _leaves(failed.value)] == [
            "session manager unavailable"
        ]
        assert lifespans == ["start 0", "stop 0"]
        assert events == ["open", "close"]

    async def test_an_app_that_only_reports_a_failed_startup_raises_too(self):
        async def app(scope, receive, send):
            await receive()
            await send({"type": "lifespan.startup.failed", "message": "no database"})

        with pytest.raises(RuntimeError, match="startup failed: no database"):
            async with serve.running_app(_fake_server(), app):
                raise AssertionError("the block must not run")

    async def test_the_store_is_open_around_the_running_app(self):
        events: list[str] = []
        server = FastMCP(name="s")
        app = serve.build_app(server, [PRIMARY], lambda _: None)
        lifespans = _counting_lifespans(app)
        storage = _storage(events)
        storage.open.side_effect = lambda: events.append(f"open {lifespans}")
        storage.close.side_effect = lambda: events.append(f"close {lifespans}")

        async with serve.running_app(server, app, client_storage=storage):
            assert events == ["open []"]

        # Opened before the app started, closed after it stopped.
        assert events == ["open []", "close ['start 0', 'stop 0']"]

    async def test_an_error_in_the_block_still_stops_everything(self):
        events: list[str] = []
        server = FastMCP(name="s")
        app = serve.build_app(server, [PRIMARY], lambda _: None)
        lifespans = _counting_lifespans(app)

        with pytest.raises(KeyError):
            async with serve.running_app(server, app, client_storage=_storage(events)):
                raise KeyError("the test failed")

        assert lifespans == ["start 0", "stop 0"]
        assert events == ["open", "close"]
