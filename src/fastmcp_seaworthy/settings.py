"""The catalog of every environment variable this package reads.

Each reader -- :meth:`OAuthStateSettings.from_env
<fastmcp_seaworthy.storage.OAuthStateSettings.from_env>`,
:meth:`ClientAllowlist.from_env
<fastmcp_seaworthy.clients.ClientAllowlist.from_env>` and
:meth:`OAuthHardening.from_env
<fastmcp_seaworthy.hardening.OAuthHardening.from_env>` -- parses and validates
its own variables. This module lists them in one place, with the name, the
default, the valid values and what each one does, and renders the table the
README shows. The tests check the catalog against the readers (each reads
exactly its catalogued variables, with the catalogued defaults, and names the
variable when it refuses a value) and against the README, so neither can
drift from the code.

A downstream package that reads settings of its own extends the catalog
rather than redefining it, and can hold its readers to the same check::

    from fastmcp_seaworthy.settings import SETTINGS, Setting, markdown_table, reads

    MY_SETTINGS = (
        *SETTINGS,
        Setting(
            name="MY_SERVER_GREETING",
            reader="my_server.Settings.from_env",
            attribute="greeting",
            default="hello",
            valid="any text",
            description="What the server says first.",
        ),
    )
    print(markdown_table(MY_SETTINGS))
    assert reads(my_server.Settings.from_env) == {"MY_SERVER_GREETING"}
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["SETTINGS", "Setting", "attribute_of", "markdown_table", "reads", "setting"]

_UNSET = object()


@dataclass(frozen=True)
class Setting:
    """One environment variable, as the README documents it.

    Attributes:
        name: The variable.
        reader: The ``from_env`` that reads it, as ``module.Class.from_env``.
        attribute: Where the value lands on the object the reader returns,
            dotted for a nested object (``registration.max_registrations``).
        default: The attribute's value when the variable is unset or empty.
        valid: The values the reader accepts; anything else fails at startup
            with an error naming the variable.
        description: What it does, in Markdown.
        shown_default: How the README shows the default, where the value
            itself would mislead (``auto`` rather than ``None``). Unset, it
            is derived from ``default``.
        secret: The value must never appear in a log or an error. The table
            marks it in its Secret column.
    """

    name: str
    reader: str
    attribute: str
    default: Any
    valid: str
    description: str
    shown_default: str | None = None
    secret: bool = False

    @property
    def default_text(self) -> str:
        """The default as the README shows it."""
        if self.shown_default is not None:
            return self.shown_default
        if self.default is None or (
            isinstance(self.default, (str, tuple, list, set, frozenset, dict))
            and not self.default
        ):
            return "unset"
        if isinstance(self.default, bool):
            return f"`{str(self.default).lower()}`"
        return f"`{self.default}`"


_STORAGE = "fastmcp_seaworthy.storage.OAuthStateSettings.from_env"
_CLIENTS = "fastmcp_seaworthy.clients.ClientAllowlist.from_env"
_HARDENING = "fastmcp_seaworthy.hardening.OAuthHardening.from_env"
_UPSTREAM = "fastmcp_seaworthy.upstream.UpstreamSettings.from_env"

SETTINGS: tuple[Setting, ...] = (
    Setting(
        name="JWT_SIGNING_KEY",
        reader=_STORAGE,
        attribute="jwt_signing_key",
        default=None,
        valid="at least 32 characters",
        description=(
            "Secret the server signs its tokens with and derives the store's "
            "encryption key from, e.g. from `secrets.token_urlsafe(32)`. Keep it "
            "in a secret store and stable across deployments. Unset, FastMCP "
            "derives both from the upstream client secret. Required with any "
            "`STORE_BACKEND` other than `file`."
        ),
        secret=True,
    ),
    Setting(
        name="STORE_BACKEND",
        reader=_STORAGE,
        attribute="store_backend",
        default="file",
        valid="`file`, `dynamodb`, `postgres`",
        description=(
            "Where the OAuth state lives: FastMCP's own encrypted file store, a "
            "DynamoDB table or a PostgreSQL table. An unknown value is an error, "
            "not a fallback to `file`."
        ),
    ),
    Setting(
        name="STORE_DYNAMODB_TABLE",
        reader=_STORAGE,
        attribute="store_dynamodb_table",
        default=None,
        valid="a table name",
        description="DynamoDB table name. Required for `STORE_BACKEND=dynamodb`.",
    ),
    Setting(
        name="STORE_DYNAMODB_REGION",
        reader=_STORAGE,
        attribute="store_dynamodb_region",
        default=None,
        valid="an AWS region",
        description=(
            "AWS region of the table. Unset, the AWS SDK's usual chain decides."
        ),
    ),
    Setting(
        name="STORE_DYNAMODB_AUTO_CREATE",
        reader=_STORAGE,
        attribute="store_dynamodb_auto_create",
        default=False,
        valid="`true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`",
        description=(
            "Create a missing table at startup. Off, a missing table fails the "
            "rollout and the server needs no `dynamodb:CreateTable`."
        ),
    ),
    Setting(
        name="STORE_POSTGRES_URL",
        reader=_STORAGE,
        attribute="store_postgres_url",
        default=None,
        valid=(
            "`postgresql://` or `postgres://` URL with user name and password "
            "percent-encoded"
        ),
        description=(
            "PostgreSQL connection URL, "
            "`postgresql://user:password@db.example.com:5432/appdb`; libpq query "
            "parameters such as `?sslmode=require` are passed on to asyncpg. "
            "Required for `STORE_BACKEND=postgres`. Percent-encode `@`, `/`, `?` "
            "and `#` in the user name and password (`%40`, `%2F`, `%3F`, `%23`). "
            "Never logged (see [PostgreSQL table](#postgresql-table))."
        ),
        secret=True,
    ),
    Setting(
        name="STORE_POSTGRES_TABLE",
        reader=_STORAGE,
        attribute="store_postgres_table",
        default=None,
        shown_default="`fastmcp_oauth_state`",
        valid=(
            "`table` or `schema.table`; each part lowercase letters, digits and "
            "underscores, not starting with a digit, at most 63 characters"
        ),
        description=(
            "Table name (see [PostgreSQL table](#postgresql-table)). Unqualified, "
            "it lives in the schema the connection's `search_path` resolves it to."
        ),
    ),
    Setting(
        name="STORE_POSTGRES_AUTO_CREATE",
        reader=_STORAGE,
        attribute="store_postgres_auto_create",
        default=False,
        valid="`true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`",
        description=(
            "Create a missing table at startup. Off, a missing table fails the "
            "rollout and the server's role needs no `CREATE` on the schema."
        ),
    ),
    Setting(
        name="ALLOWED_CLIENT_IDS",
        reader=_CLIENTS,
        attribute="client_ids",
        default=(),
        valid=(
            "`client_id`s and `https://` URLs ending in `/`, separated by commas "
            "or whitespace"
        ),
        description=(
            "The OAuth clients the server accepts: exact `client_id`s, or "
            "`https://` URLs ending in `/` that allow every `client_id` under "
            "them (see [Limiting which clients connect]"
            "(#limiting-which-clients-connect)). Unset, every client is accepted "
            "and DCR stays open (see `DCR_ENABLED`). Set, DCR is off."
        ),
    ),
    Setting(
        name="ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS",
        reader=_CLIENTS,
        attribute="upstream_client_redirect_uris",
        default=(),
        valid=(
            "redirect URI patterns of FastMCP's `allowed_client_redirect_uris`, "
            "separated by commas or whitespace"
        ),
        description=(
            "The redirect URIs a client sending the `client_id` of the upstream "
            "application's static client may use (e.g. `http://localhost:*`). "
            "Required when `ALLOWED_CLIENT_IDS` allows the upstream `client_id`, "
            "and applied to that client only (see [The upstream `client_id`]"
            "(#the-upstream-client_id))."
        ),
    ),
    Setting(
        name="DCR_ENABLED",
        reader=_CLIENTS,
        attribute="registration.enabled",
        default=None,
        shown_default="`auto`",
        valid="`auto`, `true`, `false`, in any case",
        description=(
            "Whether the server offers Dynamic Client Registration (see "
            "[DCR clients](#dcr-clients)). `auto` offers it exactly when "
            "`ALLOWED_CLIENT_IDS` is unset. `true` together with "
            "`ALLOWED_CLIENT_IDS` is an error at startup."
        ),
    ),
    Setting(
        name="DCR_MAX_REGISTRATIONS_PER_IP",
        reader=_CLIENTS,
        attribute="registration.max_registrations_per_ip",
        default=10,
        valid="`0` or more; `0` means no limit",
        description=(
            "Registrations one source address (an IPv4 address or an IPv6 /64) "
            "may make per quota window while DCR is on."
        ),
    ),
    Setting(
        name="DCR_MAX_REGISTRATIONS",
        reader=_CLIENTS,
        attribute="registration.max_registrations",
        default=100,
        valid="`0` or more; `0` means no limit",
        description=(
            "Registrations all sources together may make per quota window while "
            "DCR is on."
        ),
    ),
    Setting(
        name="DCR_QUOTA_WINDOW_SECONDS",
        reader=_CLIENTS,
        attribute="registration.quota_window_seconds",
        default=3600,
        valid="`1` or more",
        description="Length of the fixed window both quotas count in, in seconds.",
    ),
    Setting(
        name="DCR_UNUSED_REGISTRATION_TTL_SECONDS",
        reader=_CLIENTS,
        attribute="registration.unused_registration_ttl_seconds",
        default=2592000,
        shown_default="`2592000` (30 days)",
        valid="`0` or more; `0` means registrations never expire",
        description=(
            "Seconds a registration stays in the store before its client got a "
            "first token."
        ),
    ),
    Setting(
        name="OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS",
        reader=_HARDENING,
        attribute="access_token_expiry_seconds",
        default=900,
        valid="`1` to `900`",
        description=(
            "Lifetime of the access tokens the server issues, in seconds (see "
            "[Hardening the token state](#hardening-the-token-state))."
        ),
    ),
    Setting(
        name="OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS",
        reader=_HARDENING,
        attribute="authorization_code_expiry_seconds",
        default=60,
        valid="`1` to `60`",
        description=(
            "Lifetime of the authorization codes the server issues, in seconds."
        ),
    ),
    Setting(
        name="OAUTH_REFRESH_GRACE_SECONDS",
        reader=_HARDENING,
        attribute="refresh_grace_seconds",
        default=5,
        valid="`0` to `60`; `0` ends the grant on any reuse",
        description=(
            "How long after a refresh the previous refresh token may be "
            "presented once more and gets the same new pair, in seconds. Later, "
            "its reuse ends the grant."
        ),
    ),
    Setting(
        name="OAUTH_MAX_REQUEST_BODY_BYTES",
        reader=_HARDENING,
        attribute="max_request_body_bytes",
        default=65536,
        valid="`0` or more; `0` means no limit",
        description="Largest request body the OAuth routes accept.",
    ),
    Setting(
        name="OAUTH_MAX_PENDING_AUTHORIZATIONS",
        reader=_HARDENING,
        attribute="max_pending_authorizations",
        default=10,
        valid="`0` or more; `0` means no limit",
        description=(
            "Authorizations one client may start from one source address (an "
            "IPv4 address or an IPv6 /64) within 15 minutes. Behind a reverse "
            "proxy, set `FORWARDED_ALLOW_IPS`, or all users share the proxy's "
            "budget."
        ),
    ),
    Setting(
        name="OAUTH_MAX_TOKEN_REQUESTS_PER_IP",
        reader=_HARDENING,
        attribute="max_token_requests_per_ip",
        default=60,
        valid="`0` or more; `0` means no limit",
        description=(
            "Requests one source address (an IPv4 address or an IPv6 /64) may "
            "send to `/token` per rate-limit window. Behind a reverse proxy, set "
            "`FORWARDED_ALLOW_IPS`, or all users share the proxy's budget."
        ),
    ),
    Setting(
        name="OAUTH_RATE_LIMIT_WINDOW_SECONDS",
        reader=_HARDENING,
        attribute="rate_limit_window_seconds",
        default=60,
        valid="`1` or more",
        description=(
            "Length of the fixed window `OAUTH_MAX_TOKEN_REQUESTS_PER_IP` counts "
            "in, in seconds."
        ),
    ),
    Setting(
        name="UPSTREAM_PROVIDER",
        reader=_UPSTREAM,
        attribute="provider",
        default=None,
        valid="`cognito`, `keycloak`, `entra`",
        description=(
            "Preset for the identity provider users sign in at, for "
            "`UpstreamSettings.build`. Unset, the server builds its auth provider "
            "itself, and the other `UPSTREAM_*` variables must be unset too."
        ),
    ),
    Setting(
        name="UPSTREAM_ISSUER_URL",
        reader=_UPSTREAM,
        attribute="issuer_url",
        default=None,
        valid="an `https://` issuer URL",
        description=(
            "The identity provider's issuer; its discovery document is read from "
            "`<issuer>/.well-known/openid-configuration` at startup. Cognito: "
            "`https://cognito-idp.<region>.amazonaws.com/<user-pool-id>`. "
            "Keycloak: `https://<host>/realms/<realm>` (`http://` only for "
            "localhost). Entra ID: `https://login.microsoftonline.com/<tenant>/v2.0`, "
            "one tenant, by ID or domain. Required with `UPSTREAM_PROVIDER`."
        ),
    ),
    Setting(
        name="UPSTREAM_CLIENT_ID",
        reader=_UPSTREAM,
        attribute="client_id",
        default=None,
        valid="a client ID",
        description=(
            "The server's client ID at the identity provider. Required with "
            "`UPSTREAM_PROVIDER`."
        ),
    ),
    Setting(
        name="UPSTREAM_CLIENT_SECRET",
        reader=_UPSTREAM,
        attribute="client_secret",
        default=None,
        valid="a client secret",
        description=(
            "The server's client secret at the identity provider. Required for "
            "Cognito; for Keycloak and Entra ID only for a confidential client."
        ),
        secret=True,
    ),
    Setting(
        name="UPSTREAM_REQUIRED_SCOPES",
        reader=_UPSTREAM,
        attribute="required_scopes",
        default=(),
        shown_default="`openid` (Cognito, Keycloak)",
        valid="scopes, separated by spaces or commas",
        description=(
            "Scopes every upstream access token must carry. Entra ID has no "
            "default and needs at least one scope of the app's own API, named "
            "without its identifier URI, such as `read`."
        ),
    ),
    Setting(
        name="UPSTREAM_AUDIENCE",
        reader=_UPSTREAM,
        attribute="audience",
        default=None,
        valid="an audience",
        description=(
            "Keycloak: the `aud` every access token must carry (add an audience "
            "mapper); unset, `aud` is not checked. Entra ID: the app's "
            "identifier URI, default `api://<client-id>`; set the app's "
            "`accessTokenAcceptedVersion` to 2. Cognito: must be unset, its "
            "access tokens have no `aud` and their `client_id` claim is checked "
            "against `UPSTREAM_CLIENT_ID`."
        ),
    ),
)
"""Every environment variable this package reads, in README order."""


def _cell(text: str) -> str:
    """``text`` as one table cell: ``|`` escaped, line breaks as spaces."""
    return " ".join(text.splitlines()).replace("|", "\\|")


def markdown_table(settings: Iterable[Setting], *, secret_column: bool = True) -> str:
    """Render ``settings`` as the Markdown table the README shows.

    The Secret column says ``yes`` for a setting whose value must come from a
    secret store and never from a plain configuration file
    (:attr:`Setting.secret`), ``no`` for every other one. ``secret_column=False``
    leaves the column out, for a document that keeps the four columns the
    table had before.

    A ``|`` in a cell is escaped and a line break becomes a space, so text of a
    downstream entry cannot split a row.
    """
    header = ["Variable", "Default", "Valid values", "Description"]
    if secret_column:
        header.insert(2, "Secret")
    rows = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
    ]
    for s in settings:
        cells = [f"`{s.name}`", s.default_text, s.valid, s.description]
        if secret_column:
            cells.insert(2, "yes" if s.secret else "no")
        rows.append("| " + " | ".join(_cell(cell) for cell in cells) + " |")
    return "\n".join(rows) + "\n"


class _RecordingEnvironment(Mapping[str, str]):
    """An environment that is empty and remembers every variable asked for."""

    def __init__(self, values: Mapping[str, str]):
        self._values = dict(values)
        self.asked: set[str] = set()

    def __getitem__(self, name: str) -> str:
        self.asked.add(name)
        return self._values[name]

    def __contains__(self, name: object) -> bool:
        if isinstance(name, str):
            self.asked.add(name)
        return name in self._values

    def __iter__(self) -> Iterator[str]:
        raise TypeError("a settings reader must ask for its variables by name")

    def __len__(self) -> int:
        return len(self._values)

    def __bool__(self) -> bool:
        # Truthy even when empty, so `environ or os.environ` keeps the recorder.
        return True


def reads(
    from_env: Callable[[Mapping[str, str]], Any],
    environ: Mapping[str, str] | None = None,
) -> set[str]:
    """The variables ``from_env`` asks for, called with ``environ`` (default empty).

    For a test that holds a reader to its catalog entries. A reader that
    iterates the environment, rather than asking for its variables by name,
    fails: its variables cannot be catalogued.
    """
    recording = _RecordingEnvironment(environ or {})
    from_env(recording)
    return recording.asked


def setting(name: str, settings: Iterable[Setting] = SETTINGS) -> Setting:
    """The catalog entry of ``name``.

    Raises:
        KeyError: If ``name`` is not catalogued.
    """
    for entry in settings:
        if entry.name == name:
            return entry
    raise KeyError(name)


def attribute_of(obj: object, entry: Setting) -> Any:
    """Follow ``entry.attribute`` on ``obj``, the object its reader returned."""
    value = obj
    for part in entry.attribute.split("."):
        value = getattr(value, part, _UNSET)
        if value is _UNSET:
            raise AttributeError(f"{entry.name}: no attribute {entry.attribute!r}")
    return value


if __name__ == "__main__":
    print(markdown_table(SETTINGS), end="")
