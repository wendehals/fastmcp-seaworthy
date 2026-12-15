# CLAUDE.md

`fastmcp-seaworthy` is a public, Apache-2.0-licensed open-source project.
Everything committed here — code, comments, docstrings, tests, docs, CI
workflows, commit messages and PR descriptions — is published to the world.

## No proprietary references

Never put references to proprietary material into this repository. That
covers anything belonging to the maintainers' employers, customers or other
non-public projects, including the non-public servers that consume this
library:

- product, project, team or codename names of commercial or internal
  offerings (including in examples, fixture values and test server names);
- company-specific hostnames, domains, URLs, tenant/user-pool/account IDs,
  ARNs, cluster or namespace names, table or secret names;
- internal issue trackers, repositories, merge requests, wikis, chat
  channels, meeting decisions or people who are not public contributors;
- deployment details of a specific non-public installation.

Use neutral placeholders instead:

| Kind | Use |
| --- | --- |
| Product / server name | `Acme Analytics`, `my-server` |
| Domains and URLs | `example.com` / `.io` / `.net` (RFC 2606) |
| Cloud IDs | obviously fake values such as `eu-central-1_XXXXXXXXX`, `tid` |
| Deployment context | generic wording: "a production deployment" |

Public third-party services, standards and projects (Cognito, Keycloak, Azure,
Google, DynamoDB, RFCs, the MCP SDK, FastMCP and its issue numbers,
`authsome-mcp-proxy`) are fine to name.

Before finishing any change, check the diff for names, hosts or IDs that come
from a non-public context and replace them.

## Scope

This package holds building blocks that any FastMCP server needs to run in
production, independent of what the server does. Something belongs here when
at least two independent servers need it and it touches no server's own domain.
Code that depends on FastMCP internals (`_lifespan_manager`, `OAuthProxy`'s key
derivation) is the strongest candidate, because this is the one place a FastMCP
release that changes them gets fixed and tested.

## Upstream contribution candidates

Workarounds here that belong in FastMCP itself. When a FastMCP release ships
one, remove the workaround and its entry, and keep the tests that guard the
behavior.

- **Client allowlist on `OAuthProxy`.** `ClientAllowlist.apply`
  (`clients.py`) patches `get_client` and `register_client` on the provider
  instance, because FastMCP has no parameter for it. Proposal: an
  `allowed_client_ids` parameter on `OAuthProxy` with the same matching rule
  (exact, or an `https://` prefix ending in `/`), which refuses an unlisted
  `client_id` before any CIMD fetch and turns DCR off, plus a redirect URI
  limit scoped to the client FastMCP builds for the upstream static
  `client_id`, which otherwise accepts any redirect URI
  (`test_without_the_allowlist_fastmcp_accepts_any_redirect_uri` notices when
  that changes). Not proposed yet; no FastMCP issue or PR covered it as of
  2026-11-10.
- **DCR switch, registration quotas and expiry of unused registrations on
  `OAuthProxy`.** `ClientAllowlist.apply` (`clients.py`) turns DCR off through
  `client_registration_options.enabled`, wraps the `/register` route returned
  by `get_routes` with a per-source and total quota counted in
  `_client_storage`, and re-puts registrations in `_client_store` with a TTL
  that the first token exchange removes. FastMCP has
  `client_registration_ttl_seconds` (since 4.2.7), which expires registrations that go that
  long without a token and takes precedence when set. Proposal: an
  `enable_dcr` parameter plus registration rate limits on `OAuthProxy`. Not
  proposed yet as of 2026-12-14.
- **Culling the default file store races with deletes on Windows.**
  `OAuthProxy._maybe_cull_expired_state` (FastMCP 4.1.7 and later,
  PrefectHQ/fastmcp#6242) starts `FileTreeStore.cull()` as a background task
  on the first OAuth write; on Windows its file reads can hold a file open
  while `exchange_authorization_code` deletes the code, which fails with
  `PermissionError` (WinError 32). `start_provider` in
  `tests/test_store_restart.py` keeps the cull from running so the tests stay
  deterministic. Not reported upstream yet as of 2026-12-14.
- **Token-state hardening on `OAuthProxy`.** `OAuthHardening.apply`
  (`hardening.py`) sets `_fastmcp_access_token_expiry_seconds`, enables
  `revocation_options` without an upstream revocation endpoint, enforces a
  shorter authorization code lifetime from `_code_store`'s `created_at`
  (FastMCP's `DEFAULT_AUTH_CODE_EXPIRY_SECONDS` is a module constant), and
  wraps `load_refresh_token`/`exchange_refresh_token` with a replay window,
  lock and reuse detection that read `_rotated_refresh_store`,
  `_ended_grant_store` and call `_end_grant` below FastMCP's fixed 60-second
  `_REFRESH_REUSE_GRACE_SECONDS`. Proposal: parameters for the code lifetime
  and the reuse grace period, an idempotent repeat within the grace period,
  revocation on by default, and `resource` and PKCE verifier checks at the
  token endpoint. Not proposed yet as of 2026-12-14.
- **Revocation by public clients in the MCP SDK.** `RevocationRequest`
  (`mcp/server/auth/handlers/revoke.py`) declares `client_secret: str | None`
  without a default, so a public client that sends only its `client_id` fails
  validation; `_PublicClientRevocation` adds an empty one. The SDK also
  advertises `client_secret_post`/`client_secret_basic` for revocation, which
  `_PublicRevocation` rewrites to `none`. Not reported upstream yet as of
  2026-12-14.
- **Unreachable key set and clock skew in `JWTVerifier`.** The presets in
  `upstream.py` override `_fetch_jwks` and `_get_jwks_key` so that a failed
  fetch of the key set, and the refusals during FastMCP's 30-second wait
  before the next fetch, raise `TokenVerificationError` instead of looking
  like an invalid token; `VerificationUnavailableMiddleware` turns that into
  `503`, since neither the MCP SDK's `BearerAuthBackend` nor Starlette handles
  it (it ends as `500`). `EntraPreset` replaces `AzureProvider`'s
  `_token_validator` after construction to use the issuer and key set from
  discovery. The clock skew is fixed: `_NBF_CLOCK_SKEW_SECONDS` (30) for
  `nbf`, none for `exp`, so issue #8's configurable skew is not offered
  (`test_the_clock_skew_is_fastmcps` notices when that changes). Proposal: a
  `leeway_seconds` parameter on `JWTVerifier` for `exp` and `nbf`, raising
  `TokenVerificationError` when the key set cannot be fetched, a `503` for it
  in the auth middleware, and discovery in `AzureProvider`. Not proposed yet
  as of 2026-12-14.
- **One server lifespan shared by several HTTP apps.** `serve_http` and
  `running_app` (`serve.py`, through `_server_lifespan`, the only place that
  does) hold the private, reference-counted `server._lifespan_manager()`
  open around the per-hostname apps, which `build_host_router` builds with
  `create_streamable_http_app` and a copy of `http_app`'s settings defaults.
  This is the reason `fastmcp` is capped below 5. FastMCP's maintainers accepted
  a public `lifespan_context()` plus `http_app(auth=...)`, where omitting
  `auth` keeps the server's provider and `None` means no auth
  (PrefectHQ/fastmcp#5648); PR #6447 implements it and was open as of
  2026-12-12. Once a release ships it: hold `server.lifespan_context()` in
  `_server_lifespan`, build each app with `server.http_app(auth=...)`, raise the
  floor to that release, reconsider the `<5` ceiling and its test in
  `test_dependency_constraints.py`, and drop the `_lifespan_manager`
  assertion in `run-smoke.yml`.
