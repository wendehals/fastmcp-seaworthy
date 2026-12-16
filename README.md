# fastmcp-seaworthy <!-- omit in toc -->

Production building blocks for [FastMCP](https://gofastmcp.com) servers: serve
one server under several public hostnames, each a full OAuth identity, keep
the OAuth proxy's state across restarts and rotations of the upstream client
secret, limit which MCP clients may connect, and sign users in at Cognito,
Keycloak or Entra ID from a handful of environment variables.

A FastMCP server that runs fine on a laptop can still fail in production: it
answers OAuth discovery under one hostname only, and with an `OAuthProxy`-based
auth provider (`OIDCProxy`, `AWSCognitoProvider`, `GoogleProvider`,
`AzureProvider`, ...) every container restart signs every user out. This
library closes both gaps with the same settings and the same code in every
server that uses it.

> [!NOTE]
> An independent project, not affiliated with PrefectHQ, the maintainers of
> FastMCP.

- [What Is This For](#what-is-this-for)
- [Installation](#installation)
- [Usage](#usage)
  - [Serving several hostnames](#serving-several-hostnames)
  - [Surviving restarts](#surviving-restarts)
  - [Limiting which clients connect](#limiting-which-clients-connect)
  - [Hardening the token state](#hardening-the-token-state)
  - [Choosing the upstream IdP](#choosing-the-upstream-idp)
  - [All together](#all-together)
- [Configuration](#configuration)
  - [Environment variables](#environment-variables)
  - [DynamoDB table](#dynamodb-table)
  - [PostgreSQL table](#postgresql-table)
- [API Reference](#api-reference)
  - [`serve_http`](#serve_http)
  - [`build_app`](#build_app)
  - [`running_app`](#running_app)
  - [`ServeOutcome`](#serveoutcome)
  - [`build_host_router`](#build_host_router)
  - [`ServingSettings`](#servingsettings)
  - [`OAuthStateSettings`](#oauthstatesettings)
  - [`build_client_storage`](#build_client_storage)
  - [`ClientStorage`](#clientstorage)
  - [`ClientAllowlist`](#clientallowlist)
  - [`DynamicClientRegistration`](#dynamicclientregistration)
  - [`OAuthHardening`](#oauthhardening)
  - [`UpstreamSettings`](#upstreamsettings)
  - [`VerificationUnavailableMiddleware`](#verificationunavailablemiddleware)
  - [`fastmcp_seaworthy.settings`](#fastmcp_seaworthysettings)
  - [`HostRouter`](#hostrouter)
  - [Helpers](#helpers)
- [Contributing](#contributing)
- [License](#license)

## What Is This For

Typical use cases:

- Reaching one MCP server under an alias domain, for clients whose networks
  block the primary TLD.
- Running an MCP server with an `OAuthProxy`-based provider on Kubernetes,
  where the container filesystem — and with it FastMCP's default OAuth state
  store — does not survive a restart.
- Rotating the upstream IdP's client secret without invalidating every issued
  token and every client registration.
- Running several replicas of one MCP server that share their OAuth state.
- Accepting only MCP clients whose vendors the operator has vetted, because
  the client sends the tool results to its vendor's LLM.
- Short token lifetimes, refreshes that survive a lost response but catch a
  stolen refresh token, and revocation that works without the upstream IdP.

## Installation

```bash
pip install fastmcp-seaworthy
# or, with uv:
uv add fastmcp-seaworthy
```

The DynamoDB store backend needs the `dynamodb` extra, the PostgreSQL one the
`postgres` extra:

```bash
pip install 'fastmcp-seaworthy[dynamodb]'
pip install 'fastmcp-seaworthy[postgres]'
# or, with uv:
uv add 'fastmcp-seaworthy[dynamodb]'
uv add 'fastmcp-seaworthy[postgres]'
```

Requires Python 3.11+ and FastMCP 4.2.8+.

## Usage

### Serving several hostnames

A FastMCP auth provider is built around one `base_url`, which it advertises
everywhere: in the protected-resource and authorization-server metadata, as the
`redirect_uri` sent to the IdP, and in the tokens it mints. FastMCP never
derives it from the request, so a provider can answer as one hostname only.
Adding a second host at the ingress fixes TLS and routing, but the server keeps
sending clients to the first hostname — the one the alias exists to avoid.

`serve_http` builds one app per base URL, each with its own provider, over one
shared FastMCP server, and routes requests between them on the `Host` header:

```python
import asyncio
import os

from fastmcp import FastMCP
from fastmcp.server.auth.providers.aws import AWSCognitoProvider
from fastmcp_seaworthy import ServingSettings, serve_http

# No auth= here: it is supplied per hostname below.
mcp = FastMCP(name="my-server")


def auth_for(base_url: str) -> AWSCognitoProvider:
    return AWSCognitoProvider(
        user_pool_id=os.environ["COGNITO_USER_POOL_ID"],
        aws_region=os.environ["COGNITO_AWS_REGION"],
        client_id=os.environ["COGNITO_CLIENT_ID"],
        client_secret=os.environ["COGNITO_CLIENT_SECRET"],
        base_url=base_url,
    )


# BASE_URLS, e.g. "https://mcp.example.io,https://mcp.example.com"
serving = ServingSettings.from_env()

asyncio.run(
    serve_http(
        mcp,
        serving.base_urls or ["http://localhost:8080"],
        auth_for,
        host="0.0.0.0",
        port=8080,
        max_request_body_size=serving.max_request_body_bytes,
        shutdown_delay=serving.shutdown_delay_seconds,
        drain_timeout=serving.shutdown_drain_seconds,
    )
)
```

`ServingSettings.from_env()` reads `BASE_URLS` and refuses an entry a server
should not be published under: one that is not an absolute `https://` URL
(`http://` is accepted for `localhost`, `127.0.0.0/8` and `::1`), one with a
user name, password, query or fragment, and two entries with the same
hostname. Unset, `base_urls` is empty and the server picks what to serve
under, as the local default above does.

The first base URL is **canonical**: it answers requests with no or an unknown
`Host` header, such as container health probes addressing the pod IP, unless
[`strict_hosts`](#refusing-other-hostnames) refuses those. Register
`{base_url}/auth/callback` as an allowed redirect URI with your IdP for every
entry. With a single base URL, the same code serves one identity.

#### Behind a reverse proxy

Behind an ingress or a TLS terminator, the hostname a client used arrives in
`X-Forwarded-Host`, and its address and scheme in `X-Forwarded-For` and
`X-Forwarded-Proto`; `Host` is often the proxy's own target, such as the pod
IP. uvicorn's proxy handling (`FORWARDED_ALLOW_IPS`) covers the address and the
scheme but not the host, so every request would land on the canonical
identity. Name the proxies in `trusted_proxies` instead:

```python
serve_http(mcp, base_urls, auth_for, trusted_proxies=["10.0.0.0/8"])
```

Entries are IP addresses, networks or `*`, as a sequence or one comma-separated
string. The router then judges the peer each connection comes from. For a
request from a trusted proxy it routes on the last `X-Forwarded-Host` entry
(the one that proxy wrote; matched without case and port), hands that host to
the app as its `Host`, so FastMCP's Host/Origin guard judges the hostname the
client used, and applies `X-Forwarded-For` and `X-Forwarded-Proto` as uvicorn
would. For any other peer nothing acts on these headers: its own `Host`
decides, so a client that reaches the server directly cannot pick an identity
with a header. Every trusted proxy must set, overwrite or append to
`X-Forwarded-Host` itself. Behind one that passes the header through, the last
entry is whatever the client sent, and the client picks the identity, past
`strict_hosts` too; trust only proxies that write it. A proxy reached over
IPv4 on a dual-stack listener (`host="::"`), whose address then reads
`::ffff:10.0.0.5`, matches the IPv4 entry. uvicorn's own proxy handling is turned off, and passing
`proxy_headers` or `forwarded_allow_ips` in `uvicorn_config` as well is a
`ValueError`.

#### Refusing other hostnames

By default the canonical identity answers every request whose `Host` matches
no base URL. FastMCP's Host/Origin guard narrows that, but always admits
`localhost`, `127.0.0.1`, `::1` and the server's own address, whatever
`allowed_hosts` says. On a public deployment a request addressed to the pod IP
or to `localhost`, through a port-forward or from a DNS-rebinding page, so
still reaches the canonical identity's MCP endpoint.

`strict_hosts=True` publishes the server under its base URLs' hostnames only:
the router answers `421 Misdirected Request` to a request for any other
hostname, and to one without a `Host`, and calls no app. Behind a trusted
proxy the forwarded host is the one judged. With `http://localhost:8000` as a
base URL, for local development, `localhost` is a configured hostname and
served as before.

Health probes that address the pod IP get `421` as well, so answer them in
front of the router, as the next section shows. Strict hosts plus health
routes in the wrapper is the recommended setup on Kubernetes.

#### Starting up

`on_started(addresses)` is called once the server is serving: after the app's
lifespan, and with it every hostname's session manager, has started, and after
the listener is bound. It is never called when either fails, nor after a
termination signal that aborted the start (see
[Shutting down](#shutting-down)), so it is the place to log or record that the
server started:

```python
def started(addresses: Sequence[tuple[str, int]]) -> None:
    logger.info("Started, listening on %s", addresses)


asyncio.run(serve_http(mcp, base_urls, auth_for, port=0, on_started=started))
```

Each address is the `(host, port)` a listener is bound to, so `port=0` reports
the port the system chose; an IPv6 host comes without brackets. A listener on
a Unix socket (`uds` or `fd` in `uvicorn_config`) is left out. A callback that
returns an awaitable is awaited before uvicorn's main loop starts, while
requests are already being served. It must return promptly: nothing bounds the
wait but a second signal, which cancels it. An exception in it is logged and
the server goes on serving.

#### Shutting down

On Kubernetes a pod that receives `SIGTERM` leaves the Service endpoints only
a moment later, so a server that closes its listener at once refuses requests
that are still being routed to it. `serve_http` shuts down in steps instead:

1. The first `SIGTERM` or `SIGINT` calls `on_shutdown_requested(signal)`, the
   place to make a readiness probe report "not ready". It must return
   promptly: the shutdown goes no further until it has. The listener stays open
   and new requests are served for `shutdown_delay` seconds
   (`SHUTDOWN_DELAY_SECONDS`).
2. Then the listener closes, and the requests in flight get `drain_timeout`
   seconds to finish (`SHUTDOWN_DRAIN_SECONDS`).
3. Requests still running at the end of the drain period are cancelled. Their
   number is logged once as a warning, without anything of the requests.
   An event stream a client merely holds open is not among them: it is ended
   as soon as the listener closes. That is sse-starlette's doing, from its
   version 3.2 on; with an older one such a stream lasts the whole drain
   period and counts as cancelled.
4. A second signal at any point ends serving at once.

A first signal that arrives before serving has begun -- before the point
where `on_started` would be called -- aborts the start instead of delaying
it. `on_shutdown_requested` is still called and awaited, so a readiness
probe can fail, but `shutdown_delay` does not apply, `on_started` is not
called and no request is served. If the signal comes before uvicorn's startup,
the app's lifespan does not start and nothing is bound. If it comes while the
app's lifespan starts, uvicorn still binds the listener, which is closed
again at once, before uvicorn's main loop; the app's lifespan is shut down as
after any run. The outcome then reports `started=False`. A second signal
ends the wait for `on_shutdown_requested` here too. `serve_http` handles
signals from the moment it hands over to uvicorn, after the store is opened
and the server's lifespan has started; a signal before that gets the
process's previous handler.

```python
import sys

ready = True


def not_ready(signal_number: int) -> None:
    global ready
    ready = False  # a /readyz route in wrap_app answers 503 from now on


outcome = asyncio.run(
    serve_http(
        mcp,
        base_urls,
        auth_for,
        on_shutdown_requested=not_ready,
        shutdown_delay=serving.shutdown_delay_seconds,
        drain_timeout=serving.shutdown_drain_seconds,
    )
)
sys.exit(1 if outcome.forced else 0)
```

`serve_http` returns a `ServeOutcome` with the first signal, the number of
requests cancelled, whether a second signal forced the end and whether serving
began. It handles the
signals itself and does not raise them again once serving has ended, so the
process exits the way the caller says, here with status 0 after a clean
shutdown. Without the keywords nothing is delayed and requests in flight get
2 seconds, as before. An event stream a client holds open counts as a request
in flight: it lasts the whole drain period and is then cancelled.

#### In front of host routing

`middleware` runs inside each hostname's app, after host routing and after
FastMCP's Host/Origin guard. Two things belong in front of both: health routes,
which must answer whatever `Host` a probe sends (a Kubernetes probe addresses
the pod IP), and a correlation ID or access log that also covers the requests
the router or the guard reject. `wrap_app` puts such a layer around the whole
router:

```python
from starlette.responses import PlainTextResponse


def with_health_routes(app):
    async def outer(scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/livez":
            await PlainTextResponse("ok")(scope, receive, send)
            return
        await app(scope, receive, send)

    return outer


asyncio.run(serve_http(mcp, base_urls, auth_for, wrap_app=with_health_routes))
```

The wrapper is called once and sees only `http` and `websocket` scopes.
`serve_http` sends lifespan events to the router itself, so a wrapper cannot
keep the per-hostname apps from starting.

### Surviving restarts

An `OAuthProxy` keeps state — the clients registered through DCR, the upstream
IdP's tokens, and the mapping from the tokens it issued to them — and signs its
tokens with a signing key. By default FastMCP keeps the state in an encrypted
file store under `${FASTMCP_HOME}` and derives the signing key from the upstream
client secret. A container restart then loses all state, and a secret rotation
strands it.

`OAuthStateSettings` reads a stable signing key and an external store from the
environment, `build_client_storage` builds that store, encrypted the way FastMCP
encrypts its own, and `provider_kwargs` hands both to the provider:

```python
from fastmcp_seaworthy import OAuthStateSettings, build_client_storage

settings = OAuthStateSettings.from_env()
storage = build_client_storage(settings)  # None for FastMCP's default file store

provider = AWSCognitoProvider(
    ...,
    **settings.provider_kwargs(storage),
)
```

`STORE_BACKEND` selects where the state lives:

| `STORE_BACKEND` | State lives in | Survives | Extra |
| --- | --- | --- | --- |
| `file` (default) | FastMCP's own encrypted file store under `${FASTMCP_HOME}` | restarts on a VM disk or a mounted volume; not a container filesystem | none |
| `dynamodb` | a DynamoDB table, shared by every replica (see [DynamoDB table](#dynamodb-table)) | any restart | `dynamodb` |
| `postgres` | a PostgreSQL table, shared by every replica (see [PostgreSQL table](#postgresql-table)) | any restart | `postgres` |

On Windows, FastMCP's default file store (FastMCP 4.1.7 and later) can fail
a sign-in with `PermissionError` (WinError 32): FastMCP culls expired entries
in the background, at most hourly, and a file the cull is reading cannot be
deleted meanwhile. Use `dynamodb` or `postgres` for a server on Windows.

Open the store before serving, so a missing table or missing permissions fail
the rollout rather than the first sign-in, and close it afterwards —
`serve_http` does both when given the store. Build it once per process: every
hostname's provider shares the one store, and with it the one DynamoDB client
or PostgreSQL connection pool.

### Limiting which clients connect

Registration tells an OAuth server which client software is asking, never
which user. Where tool results may only reach service providers the operator
has vetted — under professional-secrecy rules or data-processing agreements,
say — the vendor of the MCP client is one of them, since the client sends the
tool results to its LLM. Behind an `OAuthProxy` the upstream IdP cannot make
that call: every token it issues names the proxy's own upstream application,
never the MCP client. The proxy is the authorization server the client talks
to, so the check belongs there.

A client identifies itself to the proxy in one of three ways:

1. **With a Client ID Metadata Document (CIMD).** The `client_id` is an HTTPS
   URL under a domain its publisher controls — Claude's is
   `https://claude.ai/oauth/mcp-oauth-client-metadata` — and the document at
   that URL lists the client's redirect URIs.
2. **With Dynamic Client Registration (DCR).** The client registers at
   `/register` and gets a random `client_id`.
3. **With the `client_id` of the upstream application's static client**,
   entered by hand: the "own OAuth client" option of Claude's custom connector
   dialog, or Claude Code's `--client-id`. FastMCP accepts it without
   registration. The rest of this section calls it the upstream `client_id`.

#### Client allowlist

The client allowlist is the mechanism that decides which clients get in. It
checks the `client_id` a client presents, whichever of the three ways it got
it, and refuses every `client_id` not on the list. Which settings limit the
clients of each way:

| Way | Client | Settings that limit it | Result |
| --- | --- | --- | --- |
| 1 | [CIMD client](#cimd-clients) | `ALLOWED_CLIENT_IDS`, with an exact or a prefix entry | Only the listed clients and publishers get in |
| 2 | [DCR client](#dcr-clients) | `DCR_ENABLED`, and the `DCR_*` quotas | Cannot be listed; setting `ALLOWED_CLIENT_IDS` or `DCR_ENABLED=false` turns DCR off and refuses every DCR client, otherwise registration is limited by quotas and unused registrations expire |
| 3 | [Upstream `client_id`](#the-upstream-client_id) | `ALLOWED_CLIENT_IDS`, with an exact entry, and `ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS` | Gets in only when listed, and only with a listed redirect URI |

The three subsections that follow explain each row.

`ClientAllowlist` reads the allowed clients from `ALLOWED_CLIENT_IDS`, and
`apply` enforces them on any `OAuthProxy` subclass:

```python
from fastmcp_seaworthy import ClientAllowlist

allowlist = ClientAllowlist.from_env()  # e.g. ALLOWED_CLIENT_IDS=https://claude.ai/

provider = allowlist.apply(AWSCognitoProvider(...))
```

Unset, every client may sign in and DCR stays open, within its
[quotas](#dcr-clients), so the call can stay in place in every deployment.
Each entry matches a `client_id` in one of two ways:

- **Exactly**, for any entry: a CIMD URL, or the upstream `client_id`.
- **As a prefix**, for an `https://` URL ending in `/`: `https://claude.ai/`
  allows every client published under that host, `https://example.com/clients/`
  every client under that path. The trailing `/` is what keeps
  `https://claude.ai/` from matching `https://claude.ai.attacker.example/`,
  which is why there are no wildcards. A `client_id` with a `.` or `..` path
  segment never matches a prefix.

Matching is case-sensitive, on the `client_id` as the client sends it.
Malformed entries — a `*`, an `http://` URL, an `https://` URL without a path
or with a query, fragment, credentials or dot segment — fail at startup.

A `client_id` that matches no entry is refused with an OAuth error and a
warning in the log, before anything else happens. The warning names the
`client_id` by a hash, and for an `https://` URL its host, never in full:
anyone can send any `client_id`, so it is attacker-chosen text. The form is
`sha256:` and the first 16 hex digits of the SHA-256 of the `client_id`,
followed by ` under https://<host>/` for an `https://` client ID, for example
`sha256:0123456789abcdef under https://claude.ai/`. `shorten_client_id` returns
it, so a server that writes records of its own about OAuth clients can name
them the same way; the format is stable API. The token endpoint looks
clients up the same way, so removing an entry stops that client from
refreshing its tokens, not only from signing in again. Access tokens already
issued stay valid until they expire.

`allowlist.describe()` returns one line naming the clients accepted, for the
startup log.

#### CIMD clients

This applies to way 1, which `ALLOWED_CLIENT_IDS` limits, with an exact or a
prefix entry. A CIMD `client_id` is a URL attributable to its publisher, so it
can be allowed by publisher with a prefix entry, and it is the way the
allowlist is designed around. A CIMD URL not on the list is never fetched,
which also removes the proxy's outbound requests for everything not on the
list.

A CIMD client may only redirect to the `redirect_uris` its own document lists,
which FastMCP enforces. That is what makes the `client_id` worth trusting:
Claude's document lists only `https://claude.ai/api/mcp/auth_callback`, so an
authorization code issued to that `client_id` can only reach Claude. Claude
Code publishes its own document,
`https://claude.ai/oauth/claude-code-client-metadata`, which lists the
loopback callbacks `http://localhost/callback` and `http://127.0.0.1/callback`,
on any port. `ALLOWED_CLIENT_IDS=https://claude.ai/` therefore admits both.
A loopback callback stays on the user's own machine, so any program running
there can present Claude Code's `client_id`: allowing a loopback client keeps
out other vendors' hosted clients, not software the user runs locally.

#### DCR clients

This applies to way 2. A `client_id` from DCR is random and anonymous, so
there is nothing to list: the allowlist and DCR cannot be used together.
Whether DCR is offered is the setting `DCR_ENABLED`:

| `ALLOWED_CLIENT_IDS` | `DCR_ENABLED` | DCR | Who gets in |
| --- | --- | --- | --- |
| unset | `auto` (default) or `true` | on, with quotas | every CIMD client, every DCR client |
| unset | `false` | off | every CIMD client |
| set | `auto` (default) or `false` | off | the listed clients |
| set | `true` | — | refused at startup |

`true` is for local and test setups that need DCR whatever else is
configured; next to an allowlist it is an error, because a protected server
never offers DCR.

With DCR off, the `/register` route and the `registration_endpoint` in the
authorization-server metadata disappear, so a client does not attempt a
registration that could only fail, and nobody can write registrations into
the store. Clients registered through DCR before are refused. Clients that
support CIMD switch to it, since the metadata advertises
`client_id_metadata_document_supported`.

With DCR on, `/register` stays unauthenticated, so two limits keep it from
filling the store every replica shares:

- **Quotas.** At most `DCR_MAX_REGISTRATIONS_PER_IP` registrations (default
  10) from one source address, an IPv6 /64 counting as one address, and
  `DCR_MAX_REGISTRATIONS` (default 100) from all sources together per
  `DCR_QUOTA_WINDOW_SECONDS` (default 3600). The next registration in the
  window is answered with `429 Too Many Requests` and a `Retry-After` for the
  window's end; failed registrations do not count. The total quota bounds
  how fast the store grows, but whoever uses it up — ten IPv4 addresses
  suffice with the defaults — keeps every other DCR client out until the
  window ends. CIMD clients are not affected; choose `DCR_MAX_REGISTRATIONS`
  with that trade-off in mind. The counters live in the store, hashed, so every replica shares
  them; they are not locked, so concurrent registrations can overshoot a
  quota by the number in flight. The source address is the one uvicorn
  reports: behind a reverse proxy, name the proxy in `trusted_proxies` (see
  [Behind a reverse proxy](#behind-a-reverse-proxy)), or every client counts
  as the proxy.
- **Expiry of unused registrations.** A registration whose client never gets
  a token disappears after `DCR_UNUSED_REGISTRATION_TTL_SECONDS` (default
  2592000, 30 days). The first token, from a sign-in or an identity
  assertion, makes it permanent. When the provider sets FastMCP's own
  `client_registration_ttl_seconds`, which expires
  registrations that go that long without a token, that lifetime applies
  instead.

`0` turns any of the three limits off.

The proxy issues no client secrets: it registers every DCR client as a public
client, with `token_endpoint_auth_method` `none`. Its metadata therefore
advertises `token_endpoint_auth_methods_supported` `["none"]`, plus
`private_key_jwt` only while CIMD is on, the one case its token endpoint
verifies it. FastMCP does this itself; the tests guard it.

#### The upstream `client_id`

This applies to way 3, which takes two settings: `ALLOWED_CLIENT_IDS`, with an
exact entry for the upstream `client_id`, and
`ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS`, which has no effect on CIMD or DCR
clients.

For the upstream `client_id`, FastMCP builds a client on the fly. That client
has no document and accepts any redirect URI, so on its own the `client_id`
would let in whoever knows it, and the authorization code would go wherever
they asked. Listing the upstream `client_id` therefore requires
`ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS`, the redirect URIs the clients sending
it may use, in the pattern syntax of FastMCP's `allowed_client_redirect_uris`.
For Claude's connector dialog, that is Claude's callback; for Claude Code, the
loopback addresses:

```bash
ALLOWED_CLIENT_IDS="https://claude.ai/ my-upstream-client-id"
ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS="https://claude.ai/api/mcp/auth_callback http://localhost:* http://127.0.0.1:*"
```

`apply` refuses to start without it. Unlike `allowed_client_redirect_uris`,
which FastMCP applies to every client, this list applies to the upstream
`client_id` only, so CIMD clients keep the redirect URIs their documents list.
When the provider also sets `allowed_client_redirect_uris`, a redirect URI has
to pass both.

The client FastMCP builds for the upstream `client_id` is a public client: it
has no secret and authenticates with PKCE alone. Way 3 therefore works only
with clients that send just a `client_id` and use PKCE, never with
confidential clients that also send a `client_secret`. Leave the secret field
empty, and never hand the upstream application's secret to a client. This
limit comes from FastMCP, not from `fastmcp-seaworthy`, which neither adds nor
removes it.

### Hardening the token state

An `OAuthProxy` issues its own access and refresh tokens. FastMCP rotates the
refresh token on every refresh and ends the grant when a rotated one comes
back, but several guarantees a production deployment needs are not on by
default. `OAuthHardening` adds them to any `OAuthProxy` subclass:

```python
from fastmcp_seaworthy import OAuthHardening

hardening = OAuthHardening.from_env()  # e.g. OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS=600

provider = hardening.apply(AWSCognitoProvider(...))
```

It combines with `ClientAllowlist.apply` in either order. Every setting has a
default, so the call can stay in place in every deployment.

**Refresh ledger.** Kept in the configured store (file, DynamoDB or
PostgreSQL), so every replica shares it:

- Every refresh rotates the refresh token (FastMCP).
- A client that lost the response, or retries, may present the previous
  refresh token once more within `OAUTH_REFRESH_GRACE_SECONDS` (default 5)
  and gets the same new pair back. The upstream IdP is not asked again.
  This weakens reuse detection on purpose: whoever presents a stolen refresh
  token within the grace period gets the same pair as the legitimate client,
  and the grant is not ended. `OAUTH_REFRESH_GRACE_SECONDS=0` closes that
  window, at the price of locking out a client that lost a response.
- A rotated refresh token presented after that ends the whole grant: the
  newer access and refresh tokens stop working too, for whoever holds them,
  since that is what a stolen token looks like.
- Two parallel refreshes of the same token cannot both rotate: the second
  gets `503 Service Unavailable` with `Retry-After: 1` while the first runs,
  and its retry gets the first one's pair. The lock is exact within a
  process; across replicas a marker in the store catches parallel refreshes,
  and should two replicas pass at the same instant, FastMCP's atomic claim
  still lets only one rotate, the other getting `invalid_grant`.

**Lifetimes.** Access tokens live `OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS` (default
and maximum 900), whatever the upstream token's lifetime; the setting reaches
FastMCP as `fastmcp_access_token_expiry_seconds`, and a shorter value already
set on the provider is kept. Authorization codes live
`OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS` (default and maximum 60) instead of
FastMCP's five minutes.

**Revocation.** `/revoke` (RFC 7009) is always offered, not only when the
upstream IdP has a revocation endpoint: revoking a refresh token ends its
grant locally, revoking an access token retires it, and the upstream IdP is
asked to revoke as well where it can. Clients authenticate there with their
`client_id` alone, which the metadata advertises as
`revocation_endpoint_auth_methods_supported: ["none"]`.

**Token request checks.** At `/token`:

- A `resource` that is not this server's resource is refused with
  `invalid_target`, for the code exchange and the refresh alike. Scheme and
  host compare case-insensitively, without a default port, a trailing slash
  or a query. Since FastMCP refuses an authorization request for another
  resource, this binds the token request to the resource of its
  authorization request.
- A PKCE `code_verifier` that is not 43 to 128 unreserved characters (RFC
  7636) is refused with `invalid_request`.

**Request limits.** They are on by default. The counters live in the store,
hashed; like the DCR quotas they are not locked, so concurrent requests can
overshoot a limit by the number in flight. A source address is an IPv4
address or an IPv6 /64.

Behind a reverse proxy or load balancer, let the server trust the proxy's
`X-Forwarded-For`: name the proxy in `trusted_proxies` (see
[Behind a reverse proxy](#behind-a-reverse-proxy)) or, without it, in
uvicorn's `FORWARDED_ALLOW_IPS`. Otherwise every request
comes from the proxy's address, and all users share one budget: with the
defaults, the eleventh sign-in through the same client within 15 minutes gets
`429`, for everyone. A refusal of a private or loopback address says so in the
log. Clients that call `/token` from their own servers, such as hosted chat
apps, share their addresses across all their users, so raise
`OAUTH_MAX_TOKEN_REQUESTS_PER_IP` for many such users.

- Request bodies above `OAUTH_MAX_REQUEST_BODY_BYTES` (default 65536) get
  `413`, on every OAuth route.
- One client may start `OAUTH_MAX_PENDING_AUTHORIZATIONS` (default 10)
  authorizations from one source address within 15 minutes, the time FastMCP
  keeps one open; more get `429`. Every started authorization counts, also
  one that completed since. Counted per client and address, so one address
  cannot use up the budget of a well-known client for everyone else.
- One source address may send `OAUTH_MAX_TOKEN_REQUESTS_PER_IP` (default 60)
  requests to `/token` per `OAUTH_RATE_LIMIT_WINDOW_SECONDS` (default 60);
  more get `429`. Per-user and per-client limits are not covered.

`0` turns any of the three limits off, and `OAUTH_REFRESH_GRACE_SECONDS=0`
ends the grant on any reuse of a rotated token.

### Choosing the upstream IdP

`UpstreamSettings` builds the `OAuthProxy` for Amazon Cognito, Keycloak or
Microsoft Entra ID from the `UPSTREAM_*` variables, so every server configures
its identity provider the same way:

```python
from fastmcp_seaworthy import UpstreamSettings

upstream = UpstreamSettings.from_env()  # e.g. UPSTREAM_PROVIDER=keycloak

provider = upstream.build(base_url, **settings.provider_kwargs(storage))
```

| `UPSTREAM_PROVIDER` | Builds | `UPSTREAM_ISSUER_URL` | Audience check |
| --- | --- | --- | --- |
| `cognito` | `AWSCognitoProvider` | `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>` | the `client_id` claim against `UPSTREAM_CLIENT_ID`; Cognito access tokens have no `aud` |
| `keycloak` | `OIDCProxy` | `https://<host>/realms/<realm>` | `aud` against `UPSTREAM_AUDIENCE`, when set |
| `entra` | `AzureProvider` | `https://login.microsoftonline.com/<tenant>/v2.0` | `aud` against the client ID and the identifier URI (`UPSTREAM_AUDIENCE`, default `api://<client-id>`) |

Each preset keeps its FastMCP provider's checks: signature, expiry, issuer,
audience and the scopes in `UPSTREAM_REQUIRED_SCOPES`, and when a token names
a key ID the cached key set lacks, a new fetch of the key set (at most every
30 seconds). On top:

- **Discovery.** Endpoints, issuer and key set location come from
  `<issuer>/.well-known/openid-configuration`, read at startup; an IdP that
  does not answer stops the server. For Entra ID this replaces
  `AzureProvider`'s derived values, so a tenant given by domain name works
  too. Multi-tenant authorities (`common`, `organizations`, `consumers`) are
  refused: their tokens carry each user's own tenant as issuer, which leaves
  nothing to check them against.
- **503 while the key set is unreachable.** FastMCP treats a failed fetch of
  the key set as an invalid token, and the `401` makes MCP clients discard
  their sign-in: a short IdP outage would sign every user out. The presets
  answer `503 Service Unavailable` with `Retry-After: 30` and an RFC 6749
  `temporarily_unavailable` error instead, until a fetch succeeds. Keys
  already cached keep working during the outage, for up to an hour after the
  last successful fetch of the key set; FastMCP keeps them no longer and does
  not refresh them in the background. Only an outage that retrying can fix
  counts: a transport error, a `5xx` or a `429`. Any other answer from the key
  set endpoint, such as `404`, stays a `401` and is logged as an error.

The clock skew allowed between server and IdP is FastMCP's and not
configurable: a token is accepted from 30 seconds before its `nbf`, and not
after its `exp`. With NTP on both sides that is rarely noticeable; a server
whose clock runs ahead of the IdP's rejects tokens just before they expire, and
the client refreshes them.

Entra ID issues v1 access tokens, whose issuer is
`https://sts.windows.net/<tenant>/`, unless the app registration's manifest
sets `accessTokenAcceptedVersion` to `2`; the preset checks the v2.0 issuer
from discovery, so set it.

A server with a provider of its own that raises FastMCP's
`TokenVerificationError` gets the same `503` by putting
`VerificationUnavailableMiddleware` in front of its `get_middleware()`.

### All together

Build the store, the allowlist and the hardening once and use them for every
hostname: the hostnames are separate OAuth identities of one deployment, not
separate deployments. Applying both in `auth_for` makes every hostname's
provider enforce them.

```python
import logging

from fastmcp_seaworthy import (
    ClientAllowlist,
    OAuthHardening,
    OAuthStateSettings,
    build_client_storage,
    serve_http,
    split_base_urls,
)


async def main() -> None:
    settings = OAuthStateSettings.from_env()
    storage = build_client_storage(settings)
    allowlist = ClientAllowlist.from_env()
    hardening = OAuthHardening.from_env()
    logging.info(settings.describe())
    logging.info(allowlist.describe())
    logging.info(hardening.describe())

    def auth_for(base_url: str) -> AWSCognitoProvider:
        provider = AWSCognitoProvider(
            ...,
            base_url=base_url,
            **settings.provider_kwargs(storage),
        )
        return hardening.apply(allowlist.apply(provider))

    await serve_http(
        mcp,
        split_base_urls(os.environ["BASE_URLS"]),
        auth_for,
        client_storage=storage,
        host="0.0.0.0",
        port=8080,
    )


asyncio.run(main())
```

## Configuration

### Environment variables

Read by `OAuthStateSettings.from_env()`, except `BASE_URLS`,
`MAX_REQUEST_BODY_BYTES` and the `SHUTDOWN_*` variables, which
`ServingSettings.from_env()` reads, `ALLOWED_CLIENT_IDS`,
`ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS` and the `DCR_*` variables, which
`ClientAllowlist.from_env()` reads, the `OAUTH_*` variables, which
`OAuthHardening.from_env()` reads, and the `UPSTREAM_*` variables, which
`UpstreamSettings.from_env()` reads. Empty values count as unset.

A value a reader refuses stops the server at startup. Each reader checks all
its variables before it raises, so its error, a `SettingsError`, lists every
refused value at once, one per line, naming the variable and what it must be.
To report the violations of several readers together, collect them:

```python
from fastmcp_seaworthy import Violations

found = Violations()
with found.collect():
    serving = ServingSettings.from_env()
with found.collect():
    state = OAuthStateSettings.from_env()
with found.collect():
    hardening = OAuthHardening.from_env()
found.raise_if_any()  # one SettingsError with everything refused
```

The Secret column marks the variables whose values are secrets: take them from
a secret store, never from a plain configuration file such as a Kubernetes
ConfigMap. Their values appear in no log line and no error message.

The table is generated from the catalog in `fastmcp_seaworthy.settings`, which
a downstream package can extend with settings of its own (see
[`fastmcp_seaworthy.settings`](#fastmcp_seaworthysettings)).

<!-- settings-table:start (generated: python -m fastmcp_seaworthy.settings) -->

| Variable | Default | Secret | Valid values | Description |
| --- | --- | --- | --- | --- |
| `BASE_URLS` | unset | no | absolute `https://` URLs, separated by commas; `http://` only for `localhost`, `127.0.0.0/8` and `::1`; no user name, password, query or fragment; one hostname each | The public base URLs the server is served under, canonical first (see [Serving several hostnames](#serving-several-hostnames)). Unset, the server decides what to serve under, for local development for instance; `serve_http` itself needs at least one. |
| `MAX_REQUEST_BODY_BYTES` | `1048576` (1 MiB) | no | `1` or more | Largest request body the MCP endpoint accepts, for `serve_http(max_request_body_size=...)`; a larger one gets `413`. The OAuth routes have their own limit, `OAUTH_MAX_REQUEST_BODY_BYTES`. |
| `SHUTDOWN_DELAY_SECONDS` | `0` | no | a number, `0` or more | Seconds the server keeps accepting requests after a termination signal, before it closes its listener. On Kubernetes, the time until the pod has left the Service endpoints. |
| `SHUTDOWN_DRAIN_SECONDS` | `25` | no | a number above `0` | Seconds requests in flight get to finish once the listener is closed; those still running then are cancelled. Delay and drain together must stay below the time the platform waits before it kills the process (30 seconds by default on Kubernetes). |
| `JWT_SIGNING_KEY` | unset | yes | at least 32 characters | Secret the server signs its tokens with and derives the store's encryption key from, e.g. from `secrets.token_urlsafe(32)`. Keep it in a secret store and stable across deployments. Unset, FastMCP derives both from the upstream client secret. Required with any `STORE_BACKEND` other than `file`. |
| `STORE_BACKEND` | `file` | no | `file`, `dynamodb`, `postgres` | Where the OAuth state lives: FastMCP's own encrypted file store, a DynamoDB table or a PostgreSQL table. An unknown value is an error, not a fallback to `file`. |
| `STORE_DYNAMODB_TABLE` | unset | no | a table name | DynamoDB table name. Required for `STORE_BACKEND=dynamodb`. |
| `STORE_DYNAMODB_REGION` | unset | no | an AWS region | AWS region of the table. Unset, the AWS SDK's usual chain decides. |
| `STORE_DYNAMODB_AUTO_CREATE` | `false` | no | `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off` | Create a missing table at startup. Off, a missing table fails the rollout and the server needs no `dynamodb:CreateTable`. |
| `STORE_POSTGRES_URL` | unset | yes | `postgresql://` or `postgres://` URL with user name and password percent-encoded | PostgreSQL connection URL, `postgresql://user:password@db.example.com:5432/appdb`; libpq query parameters such as `?sslmode=require` are passed on to asyncpg. Required for `STORE_BACKEND=postgres`. Percent-encode `@`, `/`, `?` and `#` in the user name and password (`%40`, `%2F`, `%3F`, `%23`). Never logged (see [PostgreSQL table](#postgresql-table)). |
| `STORE_POSTGRES_TABLE` | `fastmcp_oauth_state` | no | `table` or `schema.table`; each part lowercase letters, digits and underscores, not starting with a digit, at most 63 characters | Table name (see [PostgreSQL table](#postgresql-table)). Unqualified, it lives in the schema the connection's `search_path` resolves it to. |
| `STORE_POSTGRES_AUTO_CREATE` | `false` | no | `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off` | Create a missing table at startup. Off, a missing table fails the rollout and the server's role needs no `CREATE` on the schema. |
| `ALLOWED_CLIENT_IDS` | unset | no | `client_id`s and `https://` URLs ending in `/`, separated by commas or whitespace | The OAuth clients the server accepts: exact `client_id`s, or `https://` URLs ending in `/` that allow every `client_id` under them (see [Limiting which clients connect](#limiting-which-clients-connect)). Unset, every client is accepted and DCR stays open (see `DCR_ENABLED`). Set, DCR is off. |
| `ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS` | unset | no | redirect URI patterns of FastMCP's `allowed_client_redirect_uris`, separated by commas or whitespace | The redirect URIs a client sending the `client_id` of the upstream application's static client may use (e.g. `http://localhost:*`). Required when `ALLOWED_CLIENT_IDS` allows the upstream `client_id`, and applied to that client only (see [The upstream `client_id`](#the-upstream-client_id)). |
| `DCR_ENABLED` | `auto` | no | `auto`, `true`, `false`, in any case | Whether the server offers Dynamic Client Registration (see [DCR clients](#dcr-clients)). `auto` offers it exactly when `ALLOWED_CLIENT_IDS` is unset. `true` together with `ALLOWED_CLIENT_IDS` is an error at startup. |
| `DCR_MAX_REGISTRATIONS_PER_IP` | `10` | no | `0` or more; `0` means no limit | Registrations one source address (an IPv4 address or an IPv6 /64) may make per quota window while DCR is on. |
| `DCR_MAX_REGISTRATIONS` | `100` | no | `0` or more; `0` means no limit | Registrations all sources together may make per quota window while DCR is on. |
| `DCR_QUOTA_WINDOW_SECONDS` | `3600` | no | `1` or more | Length of the fixed window both quotas count in, in seconds. |
| `DCR_UNUSED_REGISTRATION_TTL_SECONDS` | `2592000` (30 days) | no | `0` or more; `0` means registrations never expire | Seconds a registration stays in the store before its client got a first token. |
| `OAUTH_ACCESS_TOKEN_EXPIRY_SECONDS` | `900` | no | `1` to `900` | Lifetime of the access tokens the server issues, in seconds (see [Hardening the token state](#hardening-the-token-state)). |
| `OAUTH_AUTHORIZATION_CODE_EXPIRY_SECONDS` | `60` | no | `1` to `60` | Lifetime of the authorization codes the server issues, in seconds. |
| `OAUTH_REFRESH_GRACE_SECONDS` | `5` | no | `0` to `60`; `0` ends the grant on any reuse | How long after a refresh the previous refresh token may be presented once more and gets the same new pair, in seconds. Later, its reuse ends the grant. |
| `OAUTH_MAX_REQUEST_BODY_BYTES` | `65536` | no | `0` or more; `0` means no limit | Largest request body the OAuth routes accept. |
| `OAUTH_MAX_PENDING_AUTHORIZATIONS` | `10` | no | `0` or more; `0` means no limit | Authorizations one client may start from one source address (an IPv4 address or an IPv6 /64) within 15 minutes. Behind a reverse proxy, name it in `serve_http(trusted_proxies=...)` or uvicorn's `FORWARDED_ALLOW_IPS`, or all users share the proxy's budget. |
| `OAUTH_MAX_TOKEN_REQUESTS_PER_IP` | `60` | no | `0` or more; `0` means no limit | Requests one source address (an IPv4 address or an IPv6 /64) may send to `/token` per rate-limit window. Behind a reverse proxy, name it in `serve_http(trusted_proxies=...)` or uvicorn's `FORWARDED_ALLOW_IPS`, or all users share the proxy's budget. |
| `OAUTH_RATE_LIMIT_WINDOW_SECONDS` | `60` | no | `1` or more | Length of the fixed window `OAUTH_MAX_TOKEN_REQUESTS_PER_IP` counts in, in seconds. |
| `UPSTREAM_PROVIDER` | unset | no | `cognito`, `keycloak`, `entra` | Preset for the identity provider users sign in at, for `UpstreamSettings.build`. Unset, the server builds its auth provider itself, and the other `UPSTREAM_*` variables must be unset too. |
| `UPSTREAM_ISSUER_URL` | unset | no | an `https://` issuer URL | The identity provider's issuer; its discovery document is read from `<issuer>/.well-known/openid-configuration` at startup. Cognito: `https://cognito-idp.<region>.amazonaws.com/<user-pool-id>`. Keycloak: `https://<host>/realms/<realm>` (`http://` only for localhost). Entra ID: `https://login.microsoftonline.com/<tenant>/v2.0`, one tenant, by ID or domain. Required with `UPSTREAM_PROVIDER`. |
| `UPSTREAM_CLIENT_ID` | unset | no | a client ID | The server's client ID at the identity provider. Required with `UPSTREAM_PROVIDER`. |
| `UPSTREAM_CLIENT_SECRET` | unset | yes | a client secret | The server's client secret at the identity provider. Required for Cognito; for Keycloak and Entra ID only for a confidential client. |
| `UPSTREAM_REQUIRED_SCOPES` | `openid` (Cognito, Keycloak) | no | scopes, separated by spaces or commas | Scopes every upstream access token must carry. Entra ID has no default and needs at least one scope of the app's own API, named without its identifier URI, such as `read`. |
| `UPSTREAM_AUDIENCE` | unset | no | an audience | Keycloak: the `aud` every access token must carry (add an audience mapper); unset, `aud` is not checked. Entra ID: the app's identifier URI, default `api://<client-id>`; set the app's `accessTokenAcceptedVersion` to 2. Cognito: must be unset, its access tokens have no `aud` and their `client_id` claim is checked against `UPSTREAM_CLIENT_ID`. |

<!-- settings-table:end -->

The values written to an external store are Fernet-encrypted with a key derived
from `JWT_SIGNING_KEY` exactly as FastMCP derives its file store's key, so the
store never holds an upstream token in plaintext. An entry written under a
different key reads as missing: clients re-register and users sign in again,
instead of every request failing. So does an entry that is not encrypted at
all: everything the server writes is, so such an entry was written by someone
with write access to the store but not the key, and is logged as a warning.

Only the values are encrypted. Each entry's collection, key and expiry are
stored as they are: client IDs, token IDs and, while they are valid,
authorization codes. None of them can be redeemed without the encrypted value
(an authorization code also needs the client's PKCE verifier), but they show
who signs in when. Treat the table's backups and exports accordingly, and
scope write access to the table to the server alone.

The check for unencrypted entries covers the external stores this library
builds. With `STORE_BACKEND=file`, FastMCP builds its own store, which still
trusts an unencrypted file. That is harmless while only the server's own
process can write to its directory, but on a volume shared with anything
else, whoever can write files there can plant state.

`JWT_SIGNING_KEY` is worth setting with the default file store too: it
decouples the stored state from the upstream client secret.

### DynamoDB table

Credentials and region come from the AWS SDK's usual chain (IRSA or EKS Pod
Identity, instance profile, `AWS_*` environment variables);
`AWS_ENDPOINT_URL_DYNAMODB` points it at DynamoDB Local for testing. Create the
table with your infrastructure code:

| Property | Value |
| --- | --- |
| Partition key | `collection` (String) |
| Sort key | `key` (String) |
| Time to live | enabled on the attribute `ttl` |
| Billing mode | any; on-demand fits the access pattern |

The server needs `dynamodb:DescribeTable`, `dynamodb:DescribeTimeToLive`,
`dynamodb:GetItem`, `dynamodb:PutItem` and `dynamodb:DeleteItem` on the table.
`STORE_DYNAMODB_AUTO_CREATE=true` additionally needs `dynamodb:CreateTable` and
`dynamodb:UpdateTimeToLive`; so does a table without TTL enabled.

### PostgreSQL table

The store is py-key-value-aio's `PostgreSQLStore`, on one asyncpg connection
pool per process. Create the table with your migrations, or let
`STORE_POSTGRES_AUTO_CREATE=true` create it:

```sql
CREATE TABLE fastmcp_oauth_state (
    collection TEXT NOT NULL,
    key TEXT NOT NULL,
    value JSONB NOT NULL,
    ttl DOUBLE PRECISION,
    created_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (collection, key)
);
CREATE INDEX idx_fastmcp_oauth_state_expires_at
    ON fastmcp_oauth_state (expires_at) WHERE expires_at IS NOT NULL;
```

The server's role needs `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the
table; `STORE_POSTGRES_AUTO_CREATE=true` additionally needs `CREATE` on the
schema.

An unqualified `STORE_POSTGRES_TABLE` resolves through the connection's
`search_path`, which by default is the role's own schema, then `public`. To
keep the table in a schema of its own — for example where the database is
the application's and its migrations own `public` — qualify it:
`STORE_POSTGRES_TABLE=oauth.fastmcp_oauth_state`. The server then sets the
pool's `search_path` to that schema alone, so the table, its index and every
query live there. The schema must exist (`CREATE SCHEMA oauth;`, with
`USAGE` granted to the server's role); auto-create creates the table, not the
schema.

At startup the server checks that the table resolves where its queries will
look for it. `PostgreSQLStore`'s own check finds a table of that name in any
schema; on its own, a same-named table elsewhere would let the server start
and fail at the first sign-in. With auto-create off a table missing from the
resolved schema fails startup, and with auto-create on a table the store
skipped because of a namesake elsewhere does too.

The connection URL usually carries the database password, so it never
appears in the startup log line, in `ClientStorage.description`, in the
settings' `repr()` or in a startup error: they name the table, the database,
and the host and port only. An error from the database driver that would
quote the URL or the password is re-raised with both replaced by `***`.

**Expired rows are not deleted.** `PostgreSQLStore` records each entry's
expiry and ignores expired entries on read, but nothing removes them, so the
table keeps every expired authorization code and token record. Unlike
DynamoDB, PostgreSQL has no time to live of its own. Prune it periodically,
e.g. from a cron job or `pg_cron`; the partial index on `expires_at` keeps
the statement cheap:

```sql
DELETE FROM fastmcp_oauth_state WHERE expires_at < now();
-- or, with a qualified STORE_POSTGRES_TABLE:
DELETE FROM oauth.fastmcp_oauth_state WHERE expires_at < now();
```

Entries without an expiry, such as DCR client registrations, are kept.

## API Reference

### `serve_http`

`async serve_http(server, base_urls, auth_for, /, *, client_storage=None, show_banner=True, host=None, port=None, log_level=None, path=None, uvicorn_config=None, json_response=None, stateless_http=None, stateless=None, middleware=None, host_origin_protection=None, allowed_hosts=None, allowed_origins=None, session_idle_timeout=None, max_request_body_size=None, trusted_proxies=None, strict_hosts=False, wrap_app=None, on_shutdown_requested=None, on_started=None, shutdown_delay=0.0, drain_timeout=None)`
— serves `server` under every base URL until uvicorn stops, and returns a
`ServeOutcome`. Mirrors
`FastMCP.run_http_async`: unset keywords fall back to FastMCP's settings, so
`FASTMCP_*` environment variables keep working.

| Parameter | Type | Description |
| --- | --- | --- |
| `server` | `FastMCP` | The server backing every identity; construct it without `auth=` |
| `base_urls` | `Sequence[str]` | Public base URLs, canonical first |
| `auth_for` | `Callable[[str], AuthProvider \| None]` | Builds the provider for one base URL |
| `client_storage` | `ClientStorage \| None` | Opened before any provider is built, closed once uvicorn stops |
| `max_request_body_size` | `int \| None` | Largest request body the MCP endpoint of every hostname accepts, in bytes; a larger one gets `413`. `None` keeps FastMCP's default (4 MiB). Independent of `OAUTH_MAX_REQUEST_BODY_BYTES`, which limits the OAuth routes |
| `trusted_proxies` | `str \| Sequence[str] \| None` | The reverse proxies whose `X-Forwarded-Host`, `-For` and `-Proto` the router acts on: IP addresses, networks or `*`. Turns uvicorn's own proxy handling off; `None` leaves it as it is (see [Behind a reverse proxy](#behind-a-reverse-proxy)) |
| `strict_hosts` | `bool` | Answer `421` to a request for a hostname that is none of the base URLs', or without one, instead of serving it from the canonical identity (see [Refusing other hostnames](#refusing-other-hostnames)) |
| `wrap_app` | `Callable[[ASGIApp], ASGIApp] \| None` | Called once with the host router; the app it returns is served in the router's place and receives every HTTP and WebSocket request first, including those the router or FastMCP's Host/Origin guard reject. It never receives lifespan events, which go to the router directly (see [In front of host routing](#in-front-of-host-routing)) |
| `on_shutdown_requested` | `Callable[[int], Awaitable[None] \| None] \| None` | Called with the signal number when the first termination signal arrives, and awaited if it returns an awaitable, before anything closes; also for a signal that aborts the start. It must return promptly: nothing bounds the wait but a second signal. An exception in it is logged and does not stop the shutdown (see [Shutting down](#shutting-down)) |
| `on_started` | `Callable[[Sequence[tuple[str, int]]], Awaitable[None] \| None] \| None` | Called once the server is serving — after the app's lifespan has started and the listener is bound, never when either fails or a signal aborted the start — with the `(host, port)` of every listener as bound (`port=0` resolved). Awaited if it returns an awaitable; a second signal cancels it. An exception in it is logged and serving goes on (see [Starting up](#starting-up)) |
| `shutdown_delay` | `float` | Seconds the server keeps serving new requests after the first signal, before it closes its listener. Not applied to a signal that arrives before serving began, which ends the run without serving. Default `0` |
| `drain_timeout` | `float \| None` | Seconds requests in flight get to finish once the listener is closed; `None` keeps 2 seconds. A `ValueError` next to `timeout_graceful_shutdown` in `uvicorn_config` |

The other keywords are those of `FastMCP.run_http_async`. With
`host_origin_protection` enabled, `allowed_hosts` must list every public
hostname, since one list applies to every identity's app.

### `build_app`

`build_app(server, base_urls, auth_for, /, *, path=None, json_response=None, stateless_http=None, middleware=None, host_origin_protection=None, allowed_hosts=None, allowed_origins=None, session_idle_timeout=None, max_request_body_size=None, trusted_proxies=None, strict_hosts=False, wrap_app=None)`
— builds the ASGI app `serve_http` serves, without serving it: the host router
with the `wrap_app` layer around it. It takes every keyword of `serve_http`
that shapes the app, with the same meaning and default (a test compares the
two signatures), so the app built here is the deployed one.

### `running_app`

`async with running_app(server, app, *, client_storage=None) as app` — runs an
app from `build_app` in-process, without uvicorn and without a network port.
It opens `client_storage`, holds the FastMCP server's lifespan open and runs
the app's ASGI lifespan, startup on entering and shutdown on leaving; a failed
startup raises. A test then sends requests through the same layers a
deployment has:

```python
import httpx
from fastmcp_seaworthy import build_app, running_app

app = build_app(mcp, ["https://mcp.example.com"], auth_for, strict_hosts=True)
async with running_app(mcp, app) as app:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://mcp.example.com"
    ) as client:
        response = await client.get("/.well-known/oauth-protected-resource/mcp")
```

One `running_app` per app at a time. With `trusted_proxies`, the peer the
router judges is the one the transport reports
(`httpx.ASGITransport(client=("10.0.0.7", 40000))`).

### `ServeOutcome`

`ServeOutcome(signal=None, cancelled_requests=0, forced=False, started=True)`
— what `serve_http` returns. Frozen dataclass.

| Attribute | Type | Description |
| --- | --- | --- |
| `signal` | `int \| None` | The first termination signal received; `None` if uvicorn stopped for another reason |
| `cancelled_requests` | `int` | Requests still running when serving ended, cancelled at the end of the drain period or by a second signal |
| `forced` | `bool` | Whether a second signal ended serving during the delay or the drain period, or ended the wait for `on_shutdown_requested` |
| `started` | `bool` | Whether serving began: the app's lifespan had started and the listener was bound, where `on_started` is called, before any signal. `False` when a first signal aborted the start, and when a uvicorn release that returns on a failed lifespan stopped that way. Defaults to `True`, so an outcome built or compared without it describes a server that served |

### `build_host_router`

`build_host_router(server, base_urls, auth_for, /, *, path=None, json_response=None, stateless_http=None, middleware=None, host_origin_protection=None, allowed_hosts=None, allowed_origins=None, session_idle_timeout=None, max_request_body_size=None, trusted_proxies=None, strict_hosts=False)`
— builds the `HostRouter` inside the app that `serve_http` serves, without the
`wrap_app` layer; `build_app` builds the whole app. To run either without
`serve_http`, use `running_app`, which holds the server lifespan open around
it as `serve_http` does.
`max_request_body_size` is the same limit as in `serve_http`; a value below 1
or one that is not a whole number raises `ValueError`.
With `trusted_proxies`, run the router with uvicorn's `proxy_headers=False`,
as `serve_http` does: uvicorn's own handling would replace the peer's address
before the router can judge it.

### `ServingSettings`

`ServingSettings(base_urls=(), max_request_body_bytes=1048576, shutdown_delay_seconds=0.0, shutdown_drain_seconds=25.0)`
— where the server is published and how it takes requests and shuts down, for
the keywords of `serve_http`. Frozen dataclass; construction raises
`SettingsError` for a base URL that breaks the rule above, naming its position
but not the URL, and for a number out of range.

| Member | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads `BASE_URLS`, `MAX_REQUEST_BODY_BYTES`, `SHUTDOWN_DELAY_SECONDS` and `SHUTDOWN_DRAIN_SECONDS` from `environ`, default `os.environ` |
| `base_urls` | The public base URLs, canonical first; empty when `BASE_URLS` is unset |
| `max_request_body_bytes` | For `serve_http(max_request_body_size=...)`; `None`, by direct construction only, keeps FastMCP's default |
| `shutdown_delay_seconds`, `shutdown_drain_seconds` | How long the server keeps accepting requests after a termination signal, and how long requests in flight then get to finish |

### `OAuthStateSettings`

`OAuthStateSettings(jwt_signing_key=None, store_backend="file", store_dynamodb_table=None, store_dynamodb_region=None, store_dynamodb_auto_create=False, store_postgres_url=None, store_postgres_table=None, store_postgres_auto_create=False)`
— the signing key and the store an `OAuthProxy` keeps its state in. Frozen
dataclass; construction raises `SettingsError` for a signing key shorter than
`MIN_JWT_SIGNING_KEY_LENGTH` (32), a combination the server could not keep
readable, a PostgreSQL URL asyncpg would misread or an invalid PostgreSQL
table name. The two secrets, `jwt_signing_key` and `store_postgres_url`, are
left out of `repr()`, and no error message quotes either.
`store_postgres_table` takes `"table"` or `"schema.table"`; `None` means
`DEFAULT_POSTGRES_TABLE` (`"fastmcp_oauth_state"`).

| Method | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads the [environment variables](#environment-variables) from `environ`, default `os.environ` |
| `describe()` | Returns one line naming the store and signing key in effect, for the startup log; never the key itself, and of a PostgreSQL URL only the host, port and database |
| `provider_kwargs(client_storage)` | Returns the `jwt_signing_key` and `client_storage` keyword arguments for an `OAuthProxy` subclass, each only when set; not for a `RemoteAuthProvider` such as `KeycloakAuthProvider` |

### `build_client_storage`

`build_client_storage(settings)` — returns the encrypted `ClientStorage` the
settings select, or `None` for FastMCP's default file store. Imports no backend
dependency for `file`; raises `RuntimeError` when the backend's extra is
missing.

### `ClientStorage`

Returned by `build_client_storage`.

| Member | Type | Description |
| --- | --- | --- |
| `store` | `AsyncKeyValue` | The encrypted store handed to providers as `client_storage` |
| `backend` | `BaseContextManagerStore` | The unencrypted backend, kept for its lifecycle |
| `description` | `str` | Names the backend's location in startup errors |
| `await open()` | `None` | Connects; raises `ValueError` naming the backend when it cannot be used |
| `await close()` | `None` | Closes the backend |

### `ClientAllowlist`

`ClientAllowlist(client_ids=(), upstream_client_redirect_uris=(), registration=DynamicClientRegistration())`
— the OAuth clients an `OAuthProxy` accepts, or every client when empty, the
redirect URIs allowed for the upstream `client_id`, and the DCR policy.
Frozen dataclass; construction raises `SettingsError`, naming the entry's
position but not the entry, for a malformed entry, for redirect URIs without
any client ID, and for client IDs together with `registration.enabled=True`.

| Member | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads `ALLOWED_CLIENT_IDS`, `ALLOWED_UPSTREAM_CLIENT_REDIRECT_URIS` and the `DCR_*` variables from `environ`, default `os.environ` |
| `enabled` | Property; whether any entry is set |
| `registration_enabled` | Property; whether DCR is offered, with `auto` resolved |
| `allows(client_id)` | Returns whether `client_id` matches an entry; always `True` when empty |
| `describe()` | Returns one line naming the clients accepted, for the startup log |
| `apply(provider)` | Returns `provider` with the allowlist and the DCR policy enforced: DCR off with an allowlist or `DCR_ENABLED=false`, otherwise limited by its quotas and expiry. Call it before the provider's routes are built. Raises `TypeError` for a provider that is not an `OAuthProxy` while there is an allowlist or DCR is off (any other provider is returned untouched), and `ValueError` when a policy is already applied or the upstream `client_id` is allowed without `upstream_client_redirect_uris` |

### `DynamicClientRegistration`

`DynamicClientRegistration(enabled=None, max_registrations_per_ip=10, max_registrations=100, quota_window_seconds=3600, unused_registration_ttl_seconds=2592000)`
— whether an `OAuthProxy` offers DCR (`None` for `auto`) and its limits while
it does; see [DCR clients](#dcr-clients). Frozen dataclass; construction
raises `SettingsError` for a negative count or a window that is not positive.

| Member | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads the `DCR_*` variables from `environ`, default `os.environ` |
| `has_quota` | Property; whether any quota is set |
| `describe()` | Returns the limits as text, for the startup log |

### `OAuthHardening`

`OAuthHardening(access_token_expiry_seconds=900, authorization_code_expiry_seconds=60, refresh_grace_seconds=5, max_request_body_bytes=65536, max_pending_authorizations=10, max_token_requests_per_ip=60, rate_limit_window_seconds=60)`
— lifetimes, refresh ledger, revocation and request limits of an
`OAuthProxy`; see [Hardening the token state](#hardening-the-token-state).
Frozen dataclass; construction raises `SettingsError`, naming the environment
variable, for a value out of its range.

| Member | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads the `OAUTH_*` variables from `environ`, default `os.environ` |
| `describe()` | Returns one line naming the settings, for the startup log |
| `apply(provider)` | Returns `provider` with the settings enforced. Call it before the provider's routes are built. Raises `TypeError` for a provider that is not an `OAuthProxy` and `ValueError` when it is already applied |

### `UpstreamSettings`

`UpstreamSettings(provider=None, issuer_url=None, client_id=None, client_secret=None, required_scopes=(), audience=None)`
— the upstream identity provider and the app registered at it; see
[Choosing the upstream IdP](#choosing-the-upstream-idp). Frozen dataclass;
construction raises `SettingsError`, naming the environment variable, for an
unknown provider, a setting without a provider, or one the provider cannot
use. `client_secret` is left out of `repr()` and every error message.

| Member | Description |
| --- | --- |
| `from_env(environ=None)` | Class method; reads the `UPSTREAM_*` variables from `environ`, default `os.environ` |
| `build(base_url, *, http_client=None, **provider_kwargs)` | Returns the preset's provider (`CognitoPreset`, `KeycloakPreset` or `EntraPreset` in `fastmcp_seaworthy.upstream`, subclasses of `AWSCognitoProvider`, `OIDCProxy` and `AzureProvider`), after reading the discovery document. `provider_kwargs` go to the provider, such as `OAuthStateSettings.provider_kwargs(...)` or `redirect_path`; `http_client` is the client the key set is fetched with, for tests. Raises `ValueError` when `provider` is unset or when neither `client_secret` nor a `jwt_signing_key` is given, and FastMCP's error when the discovery document cannot be read |

### `VerificationUnavailableMiddleware`

`VerificationUnavailableMiddleware(app, retry_after_seconds=30)` — ASGI
middleware that answers a request whose token could not be checked, signalled
by FastMCP's `TokenVerificationError`, with `503`, `Retry-After` and an RFC
6749 `temporarily_unavailable` error, instead of the `500` it ends in
otherwise. An error raised after the response has started passes through. The
presets add it in front of their authentication middleware.

### `fastmcp_seaworthy.settings`

The catalog of every environment variable above, from which the table in
[Environment variables](#environment-variables) is generated
(`python -m fastmcp_seaworthy.settings`). Tests hold each reader to it: a
reader asks for exactly its catalogued variables, an unset variable yields the
catalogued default, a refused value names its variable, and several refused
values are reported in one error.

| Member | Description |
| --- | --- |
| `Setting(name, reader, attribute, default, valid, description, shown_default=None, secret=False)` | One variable: the `from_env` that reads it, the attribute its value lands on (dotted for a nested object), the default, the valid values, and a Markdown description. Frozen dataclass |
| `SETTINGS` | Every `Setting` this package reads, in the order of the table |
| `markdown_table(settings, *, secret_column=True)` | Renders settings as the table above, with a Secret column that says `yes` for an entry with `secret=True` and `no` otherwise; `secret_column=False` leaves that column out. A downstream package passes `(*SETTINGS, *its_own)` to document all of them in one table |
| `reads(from_env, environ=None)` | Returns the variables `from_env` asks for, called with `environ` (default empty), so a downstream package can hold its own readers to its catalog entries. Raises `TypeError` for a reader that iterates the environment instead of asking by name |
| `setting(name, settings=SETTINGS)` | Returns the entry of `name`; raises `KeyError` for one not catalogued |
| `attribute_of(obj, setting)` | Follows `setting.attribute` on the object its reader returned |
| `Violation(name, rule, value=None)` | One refused value: the variable, what it must be, worded to follow the name, and the value, which is `None` for a secret. `str()` gives `NAME rule -- got 'value'`. Frozen dataclass |
| `SettingsError(violations, *, settings=None)` | What every reader raises: a `ValueError` whose `violations` holds each `Violation`, in catalog order, and whose message lists them one per line. The value of a catalogued secret is dropped. `settings` is the catalog for order and secrets, default `SETTINGS`; `SettingsError.of(name, rule, value=None)` builds one with a single violation |
| `Violations()` | Collects violations to raise them as one error: `with found.collect():` keeps those of a `SettingsError` raised in the block, `found.add(name, rule, value=None)` records one, `found.raise_if_any()` raises a `SettingsError` if there are any, and `found.finish(build)` returns `build()` unless it or anything before was refused |

### `HostRouter`

`HostRouter(apps, canonical_base_url, *, trusted_proxies=None, strict_hosts=False)` — an ASGI app
dispatching to per-hostname child apps keyed by base URL, and running every
child's lifespan under its own. Rejects an empty mapping, two base URLs sharing
a hostname, and a canonical base URL that is not among them. With
`trusted_proxies`, a request from a listed peer is routed on its
`X-Forwarded-Host` (see [Behind a reverse proxy](#behind-a-reverse-proxy)); an
entry that is not an IP address, a network or `*` raises `ValueError`.
With `strict_hosts`, a request for a hostname of none of the base URLs, or
without one, gets `421` and reaches no child (see
[Refusing other hostnames](#refusing-other-hostnames)).

### Helpers

| Function | Description |
| --- | --- |
| `split_base_urls(raw)` | Splits a comma-separated list of base URLs, drops blank entries and checks them with `check_distinct_hosts` |
| `check_distinct_hosts(base_urls)` | Raises `ValueError` for an entry without a hostname or two entries sharing one |
| `host_of(base_url)` | Returns the lower-cased, port-less hostname of a base URL |
| `storage_encryption_key(jwt_signing_key)` | Derives the store's Fernet key from a signing key, as FastMCP does |
| `shorten_client_id(client_id)` | Returns the form a `client_id` is logged in: `sha256:` and the first 16 hex digits of its SHA-256, followed by ` under https://<host>/` for an `https://` client ID with a plain ASCII host. The format is stable; see [Limiting which clients connect](#limiting-which-clients-connect) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## License

Apache-2.0 — see [LICENSE](LICENSE).
