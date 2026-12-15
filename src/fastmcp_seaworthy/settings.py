"""The catalog of every environment variable this package reads.

Each reader -- :meth:`ServingSettings.from_env
<fastmcp_seaworthy.serve.ServingSettings.from_env>`,
:meth:`OAuthStateSettings.from_env
<fastmcp_seaworthy.storage.OAuthStateSettings.from_env>`,
:meth:`ClientAllowlist.from_env
<fastmcp_seaworthy.clients.ClientAllowlist.from_env>`,
:meth:`OAuthHardening.from_env
<fastmcp_seaworthy.hardening.OAuthHardening.from_env>` and
:meth:`UpstreamSettings.from_env
<fastmcp_seaworthy.upstream.UpstreamSettings.from_env>` -- parses and validates
its own variables. This module lists them in one place, with the name, the
default, the valid values and what each one does, and renders the table the
README shows. The tests check the catalog against the readers (each reads
exactly its catalogued variables, with the catalogued defaults, and names the
variable when it refuses a value) and against the README, so neither can
drift from the code.

A reader does not stop at the first value it refuses. It checks all its
variables and raises one :class:`SettingsError` that carries a
:class:`Violation` for each, so an operator with three typos needs one
restart, not three. A server with several readers, its own included, reports
them together with :class:`Violations`::

    from fastmcp_seaworthy.settings import Violations

    found = Violations()
    with found.collect():
        state = OAuthStateSettings.from_env()
    with found.collect():
        hardening = OAuthHardening.from_env()
    if not my_greeting:
        found.add("MY_SERVER_GREETING", "must not be empty")
    found.raise_if_any()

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

from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any, TypeVar

__all__ = [
    "SETTINGS",
    "Setting",
    "SettingsError",
    "Violation",
    "Violations",
    "attribute_of",
    "markdown_table",
    "reads",
    "setting",
]

_UNSET = object()

T = TypeVar("T")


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


_SERVING = "fastmcp_seaworthy.serve.ServingSettings.from_env"
_STORAGE = "fastmcp_seaworthy.storage.OAuthStateSettings.from_env"
_CLIENTS = "fastmcp_seaworthy.clients.ClientAllowlist.from_env"
_HARDENING = "fastmcp_seaworthy.hardening.OAuthHardening.from_env"
_UPSTREAM = "fastmcp_seaworthy.upstream.UpstreamSettings.from_env"

SETTINGS: tuple[Setting, ...] = (
    Setting(
        name="BASE_URLS",
        reader=_SERVING,
        attribute="base_urls",
        default=(),
        valid=(
            "absolute `https://` URLs, separated by commas; `http://` only for "
            "`localhost`, `127.0.0.0/8` and `::1`; no user name, password, query "
            "or fragment; one hostname each"
        ),
        description=(
            "The public base URLs the server is served under, canonical first "
            "(see [Serving several hostnames](#serving-several-hostnames)). "
            "Unset, the server decides what to serve under, for local "
            "development for instance; `serve_http` itself needs at least one."
        ),
    ),
    Setting(
        name="MAX_REQUEST_BODY_BYTES",
        reader=_SERVING,
        attribute="max_request_body_bytes",
        default=1048576,
        shown_default="`1048576` (1 MiB)",
        valid="`1` or more",
        description=(
            "Largest request body the MCP endpoint accepts, for "
            "`serve_http(max_request_body_size=...)`; a larger one gets `413`. "
            "The OAuth routes have their own limit, "
            "`OAUTH_MAX_REQUEST_BODY_BYTES`."
        ),
    ),
    Setting(
        name="SHUTDOWN_DELAY_SECONDS",
        reader=_SERVING,
        attribute="shutdown_delay_seconds",
        default=0,
        valid="a number, `0` or more",
        description=(
            "Seconds the server keeps accepting requests after a termination "
            "signal, before it closes its listener. On Kubernetes, the time "
            "until the pod has left the Service endpoints."
        ),
    ),
    Setting(
        name="SHUTDOWN_DRAIN_SECONDS",
        reader=_SERVING,
        attribute="shutdown_drain_seconds",
        default=25,
        valid="a number above `0`",
        description=(
            "Seconds requests in flight get to finish once the listener is "
            "closed; those still running then are cancelled. Delay and drain "
            "together must stay below the time the platform waits before it "
            "kills the process (30 seconds by default on Kubernetes)."
        ),
    ),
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
            "proxy, name it in `serve_http(trusted_proxies=...)` or uvicorn's "
            "`FORWARDED_ALLOW_IPS`, or all users share the proxy's budget."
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
            "send to `/token` per rate-limit window. Behind a reverse proxy, "
            "name it in `serve_http(trusted_proxies=...)` or uvicorn's "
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


@dataclass(frozen=True)
class Violation:
    """One value a settings reader refuses.

    Attributes:
        name: The environment variable.
        rule: What the variable must be, worded to follow its name: ``must be
            a whole number between 1 and 900``, ``is required for
            STORE_BACKEND=postgres``.
        value: The refused value. ``None`` for a secret
            (:attr:`Setting.secret`), for a value that may carry one or that
            is attacker-chosen text, and where there is no single value to
            show, as for a variable that is missing.

    ``str()`` gives the sentence an error shows: the name, the rule and, when
    there is one, the value.
    """

    name: str
    rule: str
    value: str | None = None

    def __str__(self) -> str:
        text = f"{self.name} {self.rule}"
        if self.value is not None:
            text += f" -- got {self.value!r}"
        return text


class SettingsError(ValueError):
    """Every value a settings reader refuses, in one error.

    A ``ValueError``, so code that catches the error the readers used to raise
    for the first refused value keeps working. ``str()`` lists the violations,
    one per line.

    Args:
        violations: What was refused. Repeated ones are dropped.
        settings: The catalog that gives the order -- catalog order, then
            everything it does not list in the order given -- and names the
            secrets, whose values are dropped here even if a violation
            carries one. A downstream package passes its extended catalog.

    Attributes:
        violations: The violations, in catalog order.
    """

    violations: tuple[Violation, ...]

    def __init__(
        self,
        violations: Iterable[Violation],
        *,
        settings: Iterable[Setting] | None = None,
    ) -> None:
        catalog = SETTINGS if settings is None else tuple(settings)
        position = {entry.name: index for index, entry in enumerate(catalog)}
        secrets = {entry.name for entry in catalog if entry.secret}
        unique = dict.fromkeys(
            replace(violation, value=None) if violation.name in secrets else violation
            for violation in violations
        )
        self.violations = tuple(
            sorted(unique, key=lambda v: position.get(v.name, len(position)))
        )
        super().__init__("\n".join(str(violation) for violation in self.violations))

    def __reduce__(self) -> tuple[Any, ...]:
        # An exception is copied and pickled from its ``args``, here the
        # message, which the constructor cannot take for the violations.
        return _restored, (type(self), self.violations, self.args)

    @classmethod
    def of(cls, name: str, rule: str, value: str | None = None) -> SettingsError:
        """An error with the one violation ``Violation(name, rule, value)``."""
        return cls((Violation(name, rule, value),))


def _restored(
    cls: type[SettingsError], violations: tuple[Violation, ...], args: tuple[Any, ...]
) -> SettingsError:
    """A copy of a :class:`SettingsError`, whatever catalog ordered the original."""
    error = cls.__new__(cls)
    error.violations = violations
    error.args = args
    return error


class Violations:
    """Collects the violations of several checks, to raise them as one error.

    Run each independent check inside :meth:`collect`, which keeps the
    violations of a :class:`SettingsError` raised there instead of letting it
    stop the checks that follow, :meth:`add` what the caller finds itself, and
    end with :meth:`raise_if_any` or :meth:`finish`.
    """

    def __init__(self) -> None:
        self._found: list[Violation] = []

    def add(self, name: str, rule: str, value: str | None = None) -> None:
        """Record ``Violation(name, rule, value)``."""
        self._found.append(Violation(name, rule, value))

    @contextmanager
    def collect(self) -> Generator[None]:
        """Keep the violations of a :class:`SettingsError` raised in the block.

        The rest of the block is skipped, as with any exception; code after
        the block runs. Any other exception passes through.
        """
        try:
            yield
        except SettingsError as error:
            self._found.extend(error.violations)

    def __bool__(self) -> bool:
        return bool(self._found)

    def __iter__(self) -> Iterator[Violation]:
        return iter(tuple(self._found))

    def raise_if_any(self, *, settings: Iterable[Setting] | None = None) -> None:
        """Raise one :class:`SettingsError` with everything collected, if anything.

        Args:
            settings: The catalog for order and secrets; see
                :class:`SettingsError`.
        """
        if self._found:
            raise SettingsError(self._found, settings=settings)

    def finish(
        self, build: Callable[[], T], *, settings: Iterable[Setting] | None = None
    ) -> T:
        """Return ``build()``, unless it or anything before it was refused.

        The last step of a reader: ``build`` constructs the settings object
        from the values parsed so far, and what its validation refuses joins
        what parsing collected in one :class:`SettingsError`.
        """
        result: list[T] = []
        with self.collect():
            result.append(build())
        self.raise_if_any(settings=settings)
        return result[0]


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
