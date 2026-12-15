"""Production building blocks for FastMCP servers.

- :mod:`fastmcp_seaworthy.serve` -- serve one server under several public
  hostnames, each a full OAuth identity.
- :mod:`fastmcp_seaworthy.storage` -- keep an OAuth proxy's state across
  restarts and rotations of the upstream client secret.
- :mod:`fastmcp_seaworthy.clients` -- limit which OAuth clients an OAuth
  proxy accepts, and whether and how much they may register.
- :mod:`fastmcp_seaworthy.hardening` -- short token lifetimes, a refresh
  ledger, revocation and request limits for an OAuth proxy.
- :mod:`fastmcp_seaworthy.upstream` -- presets for Cognito, Keycloak and
  Entra ID as the upstream identity provider, answering ``503`` while its key
  set is unreachable.
- :mod:`fastmcp_seaworthy.host_router` -- the ``Host``-based ASGI dispatch
  underneath :mod:`~fastmcp_seaworthy.serve`.
"""

from .clients import ClientAllowlist, DynamicClientRegistration, shorten_client_id
from .hardening import OAuthHardening
from .host_router import HostRouter, check_distinct_hosts, host_of, split_base_urls
from .serve import (
    AppWrapper,
    AuthFactory,
    ServeOutcome,
    ServingSettings,
    ShutdownCallback,
    StartedCallback,
    build_app,
    build_host_router,
    running_app,
    serve_http,
)
from .settings import SettingsError, Violation, Violations
from .storage import (
    DEFAULT_POSTGRES_TABLE,
    MIN_JWT_SIGNING_KEY_LENGTH,
    ClientStorage,
    OAuthStateSettings,
    StoreBackend,
    build_client_storage,
    storage_encryption_key,
)
from .upstream import UpstreamSettings, VerificationUnavailableMiddleware

__all__ = [
    "DEFAULT_POSTGRES_TABLE",
    "MIN_JWT_SIGNING_KEY_LENGTH",
    "AppWrapper",
    "AuthFactory",
    "ClientAllowlist",
    "ClientStorage",
    "DynamicClientRegistration",
    "HostRouter",
    "OAuthHardening",
    "OAuthStateSettings",
    "ServeOutcome",
    "ServingSettings",
    "SettingsError",
    "ShutdownCallback",
    "StartedCallback",
    "StoreBackend",
    "UpstreamSettings",
    "VerificationUnavailableMiddleware",
    "Violation",
    "Violations",
    "build_app",
    "build_client_storage",
    "build_host_router",
    "check_distinct_hosts",
    "host_of",
    "running_app",
    "serve_http",
    "shorten_client_id",
    "split_base_urls",
    "storage_encryption_key",
]
