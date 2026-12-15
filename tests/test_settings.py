"""The settings catalog against the readers and the README.

The catalog in :mod:`fastmcp_seaworthy.settings` documents every environment
variable; these tests make sure it cannot drift from the code that reads them
or from the README table generated from it.
"""

from __future__ import annotations

import importlib
import os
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
