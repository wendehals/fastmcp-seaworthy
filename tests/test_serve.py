"""Tests for serving one FastMCP server under several hostnames."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import httpx2
import pytest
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
        assert args == (router_cls.return_value,)
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9000
        assert kwargs["lifespan"] == "on"
        assert kwargs["timeout_graceful_shutdown"] == 5

    async def test_stateless_is_an_alias_for_stateless_http(self):
        with (
            patch.object(serve, "build_host_router") as build_router,
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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


@asynccontextmanager
async def serving(server: FastMCP, base_urls, auth_for=lambda _: None, **kwargs):
    """Run ``serve_http`` for real, on a free loopback port, in a task.

    Yields the base URL to reach it at and the running ``uvicorn.Server``.
    Leaving the block asks uvicorn to stop, unless the test stopped it
    already, and awaits ``serve_http``; its result is the task's.
    """
    created: list[uvicorn.Server] = []

    class CapturedServer(uvicorn.Server):
        def __init__(self, config):
            super().__init__(config)
            created.append(self)

    config = {"log_level": "warning", **kwargs.pop("uvicorn_config", {})}
    with patch.object(serve.uvicorn, "Server", CapturedServer):
        task = asyncio.create_task(
            serve.serve_http(
                server,
                base_urls,
                auth_for,
                host="127.0.0.1",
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
            yield f"http://127.0.0.1:{port}", created[0], task
        finally:
            if created:
                created[0].should_exit = True
            await asyncio.wait_for(task, timeout=30)


async def _served_app(server: FastMCP, base_urls, **kwargs):
    """The app ``serve_http`` hands to uvicorn, without starting uvicorn."""
    with patch.object(serve, "uvicorn") as uvicorn_mod:
        uvicorn_mod.Server.return_value.serve = AsyncMock()
        await serve.serve_http(
            server, base_urls, lambda _: None, show_banner=False, **kwargs
        )
    return uvicorn_mod.Config.call_args.args[0]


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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
            patch.object(serve, "uvicorn") as uvicorn_mod,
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
