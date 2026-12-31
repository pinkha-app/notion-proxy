# notion-proxy

**The one server Pinkha talks to, for one job: signing in to Notion.**

[Pinkha](https://github.com/pinkha-app/pinkha) imports a Notion workspace
directly from the iPhone or iPad. To do that, it needs a Notion access token,
and Notion only hands one out in exchange for the app's `client_secret`. That
secret must never ship inside the app, where anyone could extract it. This
service keeps it, and does the exchange.

It stores nothing: no database, no account, no copy of the token.

---

## The sign-in, step by step

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/oauth-dark.svg">
  <img src="diagrams/oauth-light.svg" alt="Seven steps between Pinkha, notion-proxy and Notion. 1: Pinkha opens the Notion sign-in page. 2: after the user agrees, Notion sends the browser to notion-proxy at GET /oauth/callback with a one-time code. 3: notion-proxy redirects to pinkha://oauth/notion with that code, which brings the user back to the app. 4: Pinkha sends the code to POST /oauth/token, signed with HMAC. 5: notion-proxy sends the code, the client_id and the client_secret to Notion. 6: Notion returns an access token. 7: notion-proxy returns the token to Pinkha and keeps no copy.">
</picture>

Why two round trips through the proxy:

| step | why it goes through here |
|---|---|
| **2 → 3** the callback | Notion accepts only `https://` redirect addresses. The app's own address, `pinkha://`, is not one, so the proxy receives the redirect and bounces it to the app. |
| **4 → 7** the token | Only the proxy knows `client_secret`. |

The callback is not signed: Notion's `code` is single-use and short-lived, and
it is worthless without the secret.

---

## Endpoints

| route | signed | what it does |
|---|---|---|
| `POST /oauth/token` | yes | exchanges a code for a token; returns Notion's JSON |
| `GET /oauth/callback` | no | forwards `code`, `state` or `error` to `pinkha://oauth/notion` |
| `GET /health` | no | liveness |

**Every route is rate-limited per IP:** 5 requests a minute, burst of 5
(`tower_governor`). The client IP is read from `X-Forwarded-For`, since behind
AWS there is no direct socket to read it from.

### How `/oauth/token` is signed

The app and the proxy share one secret, `PROXY_HMAC_SECRET`. Each request
carries three headers:

| header | value |
|---|---|
| `X-Pinkha-Timestamp` | Unix seconds |
| `X-Pinkha-Nonce` | random, per request |
| `X-Pinkha-Signature` | hex of HMAC-SHA256(secret, `"{timestamp}\n{nonce}\n{body}"`) |

A request older or newer than **±300 seconds** is refused. Nonces are not
remembered on the server: the short window is the replay defense.

---

## Inside

Hexagonal layout: each layer owns one concern, and dependencies point inward.

| layer | what lives there |
|---|---|
| `domain/` | pure logic: signature check, token types, the `NotionGateway` and `Clock` ports |
| `application/` | the one use case, `exchange_token`: verify, parse, call Notion |
| `infrastructure/` | the adapters: HTTP call to `api.notion.com`, system clock, config from env |
| `interface/` | axum: routes, handlers, CORS, error mapping, Sentry, rate limit |

**One binary, two ways to run.** `main.rs` checks `AWS_LAMBDA_FUNCTION_NAME`.
On AWS it hands the router to `lambda_http`; anywhere else it listens on
`$PORT`. TLS goes through `rustls`, so the Linux ARM64 build cross-compiles
from macOS without OpenSSL.

---

## Run it

```sh
cp .env.example .env        # then fill in the three required values
cargo run                   # http://localhost:3000
```

| variable | required | what it is |
|---|---|---|
| `NOTION_CLIENT_ID` | yes | from the Notion integration |
| `NOTION_CLIENT_SECRET` | yes | from the Notion integration |
| `PROXY_HMAC_SECRET` | yes | shared with the app; `openssl rand -hex 32` |
| `SENTRY_DSN` | no | error reporting |
| `ALLOWED_ORIGINS` | no | CORS origins, comma-separated; empty for the app alone |
| `NOTION_BASE_URL` | no | overridden by tests to point at a mock |
| `PORT` | no | default `3000` |

The service refuses to start if a required value is missing.

## Test

```sh
cargo test                                  # unit + tests/http.rs + tests/e2e.rs
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo llvm-cov --all-targets                # CI fails under 90 % of lines
```

`tests/e2e.rs` runs the whole chain against a `wiremock` copy of
`api.notion.com`. Enable the pre-commit hook (fmt, clippy, test) once per
clone with `git config core.hooksPath .githooks`.

---

## Where it runs

| | |
|---|---|
| runtime | AWS Lambda, `provided.al2023`, ARM64, 256 MB |
| in front | an API Gateway HTTP API |
| deploy | by hand; no pipeline deploys it |

## Branches

```
dev → staging → master
```

Work lands on `dev`. A pull request to `staging` must come from `dev`, one to
`master` from `staging` (`.github/workflows/branch-policy.yml`). CI runs the
tests, `cargo audit` and coverage on every push and pull request to `dev` and
`master`.

## Diagrams

`diagrams/*.d2`, rendered in dark and light by `diagrams/render.py`, a copy of
[pinkha-app/.github](https://github.com/pinkha-app/.github/tree/main/diagrams)'s:

```sh
diagrams/render.py diagrams/oauth.d2 diagrams
```

---

Made by **Gloire Bikouta**.
