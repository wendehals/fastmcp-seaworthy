"""The settings catalog against the readers and the README.

The catalog in :mod:`fastmcp_seaworthy.settings` documents every environment
variable; these tests make sure it cannot drift from the code that reads them
or from the README table generated from it.
"""

from __future__ import annotations

import copy
import importlib
import os
import pickle
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from fastmcp_seaworthy.settings import (
    SETTINGS,
    Setting,
    SettingsError,
    Violation,
    Violations,
    attribute_of,
    markdown_table,
    reads,
    setting,
)

README = Path(__file__).resolve().parent.parent / "README.md"
TABLE = re.compile(
    r"<!-- settings-table:start[^>]*-->\n\n(.*?)\n<!-- settings-table:end -->",
    re.DOTALL,
)

SIGNING_KEY = "settings-test-signing-key-0123456789abcdef"
POSTGRES_URL = "postgresql://user:password@db.example.com:5432/appdb"

READERS = sorted({entry.reader for entry in SETTINGS})

INVALID: dict[str, dict[str, str]] = {
    "BASE_URLS": {"BASE_URLS": "http://mcp.example.com"},
    "MAX_REQUEST_BODY_BYTES": {"MAX_REQUEST_BODY_BYTES": "0"},
    "SHUTDOWN_DELAY_SECONDS": {"SHUTDOWN_DELAY_SECONDS": "-1"},
    "SHUTDOWN_DRAIN_SECONDS": {"SHUTDOWN_DRAIN_SECONDS": "0"},
    "JWT_SIGNING_KEY": {"JWT_SIGNING_KEY": "too-short"},
    "STORE_BACKEND": {"STORE_BACKEND": "s3"},
    "STORE_DYNAMODB_TABLE": {
        "STORE_BACKEND": "dynamodb",
        "JWT_SIGNING_KEY": SIGNING_KEY,
    },
    "STORE_DYNAMODB_AUTO_CREATE": {"STORE_DYNAMODB_AUTO_CREATE": "maybe"},
    "STORE_POSTGRES_URL": {
        "STORE_BACKEND": "postgres",
        "JWT_SIGNING_KEY": SIGNING_KEY,
        "STORE_POSTGRES_URL": "postgresql://user:p@ss@db.example.com/appdb",
    },
    "STORE_POSTGRES_TABLE": {
        "STORE_BACKEND": "postgres",
        "JWT_SIGNING_KEY": SIGNING_KEY,
        "STORE_POSTGRES_URL": POSTGRES_URL,
        "STORE_POSTGRES_TABLE": "Not-A-Table",
    },
    "STORE_POSTGRES_AUTO_CREATE": {"STORE_POSTGRES_AUTO_CREATE": "maybe"},
    "ALLOWED_CLIENT_IDS": {"ALLOWED_CLIENT_IDS": "http://clients.example.com/"},
    "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS": {
        "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS": "http://localhost:*"
    },
    "DCR_ENABLED": {"DCR_ENABLED": "sometimes"},
    "DCR_MAX_REGISTRATIONS_PER_IP": {"DCR_MAX_REGISTRATIONS_PER_IP": "-1"},
    "DCR_MAX_REGISTRATIONS": {"DCR_MAX_REGISTRATIONS": "many"},
    "DCR_QUOTA_WINDOW_SECONDS": {"DCR_QUOTA_WINDOW_SECONDS": "0"},
    "DCR_UNUSED_REGISTRATION_TTL_SECONDS": {
        "DCR_UNUSED_REGISTRATION_TTL_SECONDS": "-1"
    },
    "OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS": {"OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS": "901"},
    "OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS": {
        "OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS": "0"
    },
    "OAUTH_REFRESH_GRACE_SECONDS": {"OAUTH_REFRESH_GRACE_SECONDS": "61"},
    "OAUTH_MAX_REQUEST_BODY_BYTES": {"OAUTH_MAX_REQUEST_BODY_BYTES": "-1"},
    "OAUTH_MAX_PENDING_AUTHORIZATIONS": {"OAUTH_MAX_PENDING_AUTHORIZATIONS": "ten"},
    "OAUTH_MAX_TOKEN_REQUESTS_PER_IP": {"OAUTH_MAX_TOKEN_REQUESTS_PER_IP": "-5"},
    "OAUTH_RATE_LIMIT_WINDOW_SECONDS": {"OAUTH_RATE_LIMIT_WINDOW_SECONDS": "0"},
    "UPSTREAM_PROVIDER": {"UPSTREAM_PROVIDER": "okta"},
    "UPSTREAM_ISSUER_URL": {
        "UPSTREAM_PROVIDER": "keycloak",
        "UPSTREAM_ISSUER_URL": "http://keycloak.example.com/realms/acme",
    },
    "UPSTREAM_CLIENT_ID": {
        "UPSTREAM_PROVIDER": "keycloak",
        "UPSTREAM_ISSUER_URL": "https://keycloak.example.com/realms/acme",
    },
    "UPSTREAM_CLIENT_SECRET": {"UPSTREAM_CLIENT_SECRET": "a-secret-but-no-provider"},
    "UPSTREAM_REQUIRED_SCOPES": {
        "UPSTREAM_PROVIDER": "entra",
        "UPSTREAM_ISSUER_URL": "https://login.microsoftonline.com/tid/v2.0",
        "UPSTREAM_CLIENT_ID": "entra-client-id",
        "UPSTREAM_REQUIRED_SCOPES": "openid offline_access",
    },
    "UPSTREAM_AUDIENCE": {
        "UPSTREAM_PROVIDER": "cognito",
        "UPSTREAM_ISSUER_URL": (
            "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_XXXXXXXXX"
        ),
        "UPSTREAM_CLIENT_ID": "cognito-client-id",
        "UPSTREAM_CLIENT_SECRET": "cognito-client-secret",
        "UPSTREAM_AUDIENCE": "cognito-client-id",
    },
}
"""An environment each reader refuses, keyed by the variable at fault."""

SECRET_PARTS = {"STORE_POSTGRES_URL": "p@ss"}
"""The secret inside a refused value, which must stay out of the error too."""

NOT_VALIDATED_BY_THE_READER = {
    # Any region name; the AWS SDK refuses an unknown one when it connects.
    "STORE_DYNAMODB_REGION",
}


def resolve(reader: str) -> Callable[[Mapping[str, str]], Any]:
    module, cls, method = reader.rsplit(".", 2)
    return getattr(getattr(importlib.import_module(module), cls), method)


class TestCatalog:
    def test_names_are_unique(self):
        names = [entry.name for entry in SETTINGS]
        assert len(names) == len(set(names))

    def test_the_readme_table_is_generated_from_the_catalog(self):
        match = TABLE.search(README.read_text(encoding="utf-8"))
        assert match is not None, "README lost the settings-table markers"
        assert match.group(1) == markdown_table(SETTINGS), (
            "README is out of date: replace the table with the output of "
            "python -m fastmcp_seaworthy.settings"
        )

    @pytest.mark.parametrize("reader", READERS)
    def test_each_reader_asks_for_exactly_its_catalogued_variables(self, reader):
        catalogued = {entry.name for entry in SETTINGS if entry.reader == reader}
        assert reads(resolve(reader)) == catalogued

    @pytest.mark.parametrize("entry", SETTINGS, ids=lambda entry: entry.name)
    def test_an_unset_variable_yields_the_catalogued_default(self, entry: Setting):
        assert attribute_of(resolve(entry.reader)({}), entry) == entry.default

    @pytest.mark.parametrize("entry", SETTINGS, ids=lambda entry: entry.name)
    def test_an_empty_variable_counts_as_unset(self, entry: Setting):
        loaded = resolve(entry.reader)({entry.name: ""})
        assert attribute_of(loaded, entry) == entry.default

    def test_every_variable_has_a_refused_value_or_a_reason_why_not(self):
        names = {entry.name for entry in SETTINGS}
        assert set(INVALID) | NOT_VALIDATED_BY_THE_READER == names
        assert not set(INVALID) & NOT_VALIDATED_BY_THE_READER

    @pytest.mark.parametrize("name", sorted(INVALID))
    def test_a_refused_value_names_its_variable(self, name: str):
        with pytest.raises(ValueError, match=rf"\b{re.escape(name)}\b"):
            resolve(setting(name).reader)(INVALID[name])

    @pytest.mark.parametrize(
        "entry",
        [entry for entry in SETTINGS if entry.secret],
        ids=lambda entry: entry.name,
    )
    def test_a_refused_secret_stays_out_of_the_error(self, entry: Setting):
        environment = INVALID[entry.name]
        with pytest.raises(ValueError) as refused:
            resolve(entry.reader)(environment)
        assert environment[entry.name] not in str(refused.value)
        if entry.name in SECRET_PARTS:
            assert SECRET_PARTS[entry.name] not in str(refused.value)


SEVERAL_INVALID: dict[str, dict[str, str]] = {
    "fastmcp_seaworthy.serve.ServingSettings.from_env": {
        "SHUTDOWN_DRAIN_SECONDS": "soon",
        "BASE_URLS": "http://mcp.example.com,https://mcp.example.io",
        "MAX_REQUEST_BODY_BYTES": "-5",
        "SHUTDOWN_DELAY_SECONDS": "-1",
    },
    "fastmcp_seaworthy.storage.OAuthStateSettings.from_env": {
        "STORE_POSTGRES_AUTO_CREATE": "maybe",
        "STORE_POSTGRES_TABLE": "Not-A-Table",
        "STORE_POSTGRES_URL": "mysql://user:p@ss@db.example.com/appdb",
        "STORE_DYNAMODB_AUTO_CREATE": "maybe",
        "STORE_BACKEND": "postgres",
        "JWT_SIGNING_KEY": "too-short",
    },
    "fastmcp_seaworthy.clients.ClientAllowlist.from_env": {
        "DCR_QUOTA_WINDOW_SECONDS": "0",
        "DCR_MAX_REGISTRATIONS": "many",
        "DCR_ENABLED": "sometimes",
        "ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS": "http://localhost:*",
    },
    "fastmcp_seaworthy.hardening.OAuthHardening.from_env": {
        "OAUTH_RATE_LIMIT_WINDOW_SECONDS": "0",
        "OAUTH_MAX_PENDING_AUTHORIZATIONS": "ten",
        "OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS": "901",
    },
    "fastmcp_seaworthy.upstream.UpstreamSettings.from_env": {
        "UPSTREAM_AUDIENCE": "cognito-client-id",
        "UPSTREAM_ISSUER_URL": "http://idp.example.com/pool",
        "UPSTREAM_PROVIDER": "cognito",
    },
}
"""An environment with several refused values per reader, written out of
catalog order. Every variable in it is at fault, except the selectors below."""

SELECTORS = {"STORE_BACKEND", "UPSTREAM_PROVIDER"}
"""Valid in :data:`SEVERAL_INVALID`: they select whose rules the others break."""

ALSO_REFUSED = {
    "fastmcp_seaworthy.upstream.UpstreamSettings.from_env": {
        # Missing rather than wrong, which the environment cannot show.
        "UPSTREAM_CLIENT_ID",
        "UPSTREAM_CLIENT_SECRET",
    },
}


class TestEveryViolationAtOnce:
    """An operator with three typos needs one restart, not three."""

    def test_every_reader_is_covered(self):
        assert set(SEVERAL_INVALID) == set(READERS)

    @pytest.mark.parametrize("reader", READERS)
    def test_a_reader_reports_all_its_violations_in_catalog_order(self, reader):
        environment = SEVERAL_INVALID[reader]
        with pytest.raises(SettingsError) as refused:
            resolve(reader)(environment)

        named = [violation.name for violation in refused.value.violations]
        catalog = [entry.name for entry in SETTINGS]
        expected = (set(environment) - SELECTORS) | ALSO_REFUSED.get(reader, set())
        assert set(named) == expected
        assert named == sorted(named, key=catalog.index)
        assert len(named) >= 2

    @pytest.mark.parametrize("reader", READERS)
    def test_the_message_has_one_line_per_violation(self, reader):
        with pytest.raises(SettingsError) as refused:
            resolve(reader)(SEVERAL_INVALID[reader])

        lines = str(refused.value).splitlines()
        assert lines == [str(violation) for violation in refused.value.violations]
        for line, violation in zip(lines, refused.value.violations):
            assert line.startswith(f"{violation.name} {violation.rule}")

    def test_it_is_still_a_value_error(self):
        with pytest.raises(ValueError, match="STORE_BACKEND"):
            resolve(setting("STORE_BACKEND").reader)(INVALID["STORE_BACKEND"])

    @pytest.mark.parametrize(
        "entry",
        [entry for entry in SETTINGS if entry.secret],
        ids=lambda entry: entry.name,
    )
    def test_a_secret_is_in_no_violation(self, entry: Setting):
        environment = {
            **SEVERAL_INVALID[entry.reader],
            **INVALID[entry.name],
        }
        with pytest.raises(SettingsError) as refused:
            resolve(entry.reader)(environment)

        secret = environment[entry.name]
        for violation in refused.value.violations:
            assert secret not in str(violation)
            assert secret not in (violation.value or "")
            if violation.name == entry.name:
                assert violation.value is None
        assert SECRET_PARTS.get(entry.name, secret) not in str(refused.value)

    def test_a_bad_flag_does_not_hide_the_settings_read_with_it(self):
        """The flag's backend is still configured: only the flag is at fault,
        not the URL read next to it."""
        with pytest.raises(SettingsError) as refused:
            resolve(setting("STORE_BACKEND").reader)(
                {
                    "STORE_BACKEND": "postgres",
                    "JWT_SIGNING_KEY": SIGNING_KEY,
                    "STORE_POSTGRES_URL": POSTGRES_URL,
                    "STORE_POSTGRES_AUTO_CREATE": "maybe",
                }
            )

        assert [violation.name for violation in refused.value.violations] == [
            "STORE_POSTGRES_AUTO_CREATE"
        ]


class TestSettingsError:
    @pytest.mark.parametrize(
        "duplicate",
        [copy.copy, copy.deepcopy, lambda error: pickle.loads(pickle.dumps(error))],
        ids=["copy", "deepcopy", "pickle"],
    )
    def test_it_can_be_copied_and_pickled(self, duplicate):
        """Whatever carries an exception between processes or keeps one for
        later does this; the order of an extended catalog survives it."""
        error = SettingsError(
            [
                Violation("BASE_URLS", "entry 1 is not a URL", "x"),
                Violation("STORE_BACKEND", "must be file"),
            ],
            settings=tuple(reversed(SETTINGS)),
        )

        again = duplicate(error)

        assert type(again) is SettingsError
        assert again.violations == error.violations
        assert str(again) == str(error)

    def test_violation_text(self):
        assert str(Violation("A", "must be set")) == "A must be set"
        assert str(Violation("A", "must be 1", "2")) == "A must be 1 -- got '2'"

    def test_violations_are_ordered_by_the_catalog_then_as_given(self):
        error = SettingsError(
            [
                Violation("MY_SECOND", "must be set"),
                Violation("STORE_BACKEND", "must be file"),
                Violation("MY_FIRST", "must be set"),
                Violation("BASE_URLS", "entry 1 is not a URL"),
            ]
        )
        assert [violation.name for violation in error.violations] == [
            "BASE_URLS",
            "STORE_BACKEND",
            "MY_SECOND",
            "MY_FIRST",
        ]

    def test_a_repeated_violation_is_reported_once(self):
        error = SettingsError([Violation("A", "must be set")] * 2)
        assert error.violations == (Violation("A", "must be set"),)

    def test_the_value_of_a_catalogued_secret_is_dropped(self):
        error = SettingsError(
            [Violation("JWT_SIGNING_KEY", "must be longer", "hunter2")]
        )
        assert error.violations == (Violation("JWT_SIGNING_KEY", "must be longer"),)
        assert "hunter2" not in str(error)

    def test_a_downstream_catalog_gives_order_and_secrets(self):
        catalog = (
            *SETTINGS,
            Setting("MY_TOKEN", "r", "token", None, "v", "d", secret=True),
            Setting("MY_GREETING", "r", "greeting", "hello", "v", "d"),
        )
        error = SettingsError(
            [
                Violation("MY_GREETING", "must not be empty", ""),
                Violation("MY_TOKEN", "must be longer", "hunter2"),
            ],
            settings=catalog,
        )
        assert error.violations == (
            Violation("MY_TOKEN", "must be longer"),
            Violation("MY_GREETING", "must not be empty", ""),
        )

    def test_of_builds_an_error_with_one_violation(self):
        error = SettingsError.of("A", "must be 1", "2")
        assert error.violations == (Violation("A", "must be 1", "2"),)


class TestViolations:
    def test_nothing_collected_raises_nothing(self):
        found = Violations()
        with found.collect():
            pass
        found.raise_if_any()
        assert not found
        assert found.finish(lambda: "built") == "built"

    def test_several_readers_report_together(self):
        """What the module docstring shows a downstream server."""
        found = Violations()
        with found.collect():
            resolve(setting("STORE_BACKEND").reader)(INVALID["STORE_BACKEND"])
        with found.collect():
            resolve(setting("DCR_ENABLED").reader)(INVALID["DCR_ENABLED"])
        found.add("MY_SERVER_GREETING", "must not be empty")

        assert found
        with pytest.raises(SettingsError) as refused:
            found.raise_if_any()
        assert [violation.name for violation in refused.value.violations] == [
            "STORE_BACKEND",
            "DCR_ENABLED",
            "MY_SERVER_GREETING",
        ]
        assert [violation.name for violation in found] == [
            "STORE_BACKEND",
            "DCR_ENABLED",
            "MY_SERVER_GREETING",
        ]

    def test_other_errors_pass_through(self):
        found = Violations()
        with pytest.raises(KeyError), found.collect():
            raise KeyError("not a settings error")

    def test_finish_adds_what_the_build_refuses(self):
        found = Violations()
        found.add("A", "must be set")

        def build():
            raise SettingsError.of("B", "must be set")

        with pytest.raises(SettingsError) as refused:
            found.finish(build)
        assert [violation.name for violation in refused.value.violations] == ["A", "B"]

    def test_finish_does_not_return_what_was_built_after_a_violation(self):
        found = Violations()
        found.add("A", "must be set")
        with pytest.raises(SettingsError):
            found.finish(lambda: "built")


class TestHelpers:
    def test_the_module_prints_the_table(self):
        printed = subprocess.run(
            [sys.executable, "-m", "fastmcp_seaworthy.settings"],
            capture_output=True,
            check=True,
            text=True,
            encoding="utf-8",
        )
        assert printed.stdout.replace("\r\n", "\n") == markdown_table(SETTINGS)

    def test_a_downstream_package_extends_the_catalog(self):
        extra = Setting(
            name="MY_SERVER_GREETING",
            reader="my_server.Settings.from_env",
            attribute="greeting",
            default="hello",
            valid="any text",
            description="What the server says first.",
        )
        table = markdown_table((*SETTINGS, extra))
        assert table.startswith(markdown_table(SETTINGS))
        assert table.endswith(
            "| `MY_SERVER_GREETING` | `hello` | no | any text | "
            "What the server says first. |\n"
        )
        assert setting("MY_SERVER_GREETING", (*SETTINGS, extra)) is extra

    def test_reads_sees_lookups_by_name(self):
        def from_env(environ: Mapping[str, str]) -> None:
            environ.get("A")
            _ = "B" in environ
            if "C" in environ:
                _ = environ["C"]

        assert reads(from_env, {"C": "1"}) == {"A", "B", "C"}

    def test_reads_refuses_a_reader_that_iterates_the_environment(self):
        with pytest.raises(TypeError, match="by name"):
            reads(lambda environ: dict(environ))

    def test_setting_of_an_unknown_name(self):
        with pytest.raises(KeyError):
            setting("NOT_A_SETTING")

    def test_attribute_of_a_missing_attribute(self):
        with pytest.raises(AttributeError, match="JWT_SIGNING_KEY"):
            attribute_of(object(), setting("JWT_SIGNING_KEY"))

    def test_reads_survives_the_environ_or_os_environ_idiom(self, monkeypatch):
        monkeypatch.setenv("FOO", "from-the-process")
        assert reads(lambda environ=None: (environ or os.environ).get("FOO")) == {"FOO"}

    def test_a_pipe_or_line_break_cannot_split_a_row(self):
        entry = Setting("X", "r", "x", 1, "a | b", "first\nsecond")
        assert markdown_table([entry]).splitlines()[-1] == (
            "| `X` | `1` | no | a \\| b | first second |"
        )

    def test_the_table_says_which_settings_are_secrets(self):
        table = markdown_table(
            [
                Setting("PLAIN", "r", "plain", 1, "v", "d"),
                Setting("HIDDEN", "r", "hidden", None, "v", "d", secret=True),
            ]
        ).splitlines()
        assert table[:2] == [
            "| Variable | Default | Secret | Valid values | Description |",
            "| --- | --- | --- | --- | --- |",
        ]
        assert table[2] == "| `PLAIN` | `1` | no | v | d |"
        assert table[3] == "| `HIDDEN` | unset | yes | v | d |"

    def test_the_readme_marks_every_secret_of_the_catalog(self):
        rows = markdown_table(SETTINGS).splitlines()[2:]
        marked = {row.split("|")[1].strip(" `") for row in rows if "| yes |" in row}
        assert marked == {entry.name for entry in SETTINGS if entry.secret}

    def test_the_secret_column_can_be_left_out(self):
        entry = Setting("HIDDEN", "r", "hidden", None, "v", "d", secret=True)
        assert markdown_table([entry], secret_column=False).splitlines() == [
            "| Variable | Default | Valid values | Description |",
            "| --- | --- | --- | --- |",
            "| `HIDDEN` | unset | v | d |",
        ]

    @pytest.mark.parametrize(
        ("default", "shown"),
        [
            (None, "unset"),
            ((), "unset"),
            ("", "unset"),
            ([], "unset"),
            (frozenset(), "unset"),
            (False, "`false`"),
            (0, "`0`"),
            (10, "`10`"),
        ],
    )
    def test_default_text(self, default: Any, shown: str):
        entry = Setting("X", "r", "x", default, "v", "d")
        assert entry.default_text == shown
