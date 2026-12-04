# Child One — Customer Orders API

A small FastAPI service for registration, authentication, catalogue management and order fulfilment.

## Run
`pip install -r requirements.txt`
`python -m app`

`python -m app` is the primary launch. It serves the application on `127.0.0.1:8000`, over plain HTTP unless TLS is configured (see [Security](#security)), and it is the only entrypoint that can pass TLS options without retyping uvicorn flags. Install into a virtual environment: an interpreter marked externally managed refuses `pip install`.

The same listener, spelled out, for an operator who wants a different host or port:
`uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers`

And the same explicit form over TLS:
`uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers --ssl-keyfile /path/to/key.pem --ssl-certfile /path/to/cert.pem`

`--no-proxy-headers` is not optional on either form. uvicorn otherwise rewrites the client address from `X-Forwarded-For` for a request from `127.0.0.1` before the application runs, which hands the rate limiter a caller-supplied header and makes `TRUST_PROXY_HOPS` inoperative — the default socket-peer keying (see [Security](#security)) would not be delivered.

Add `--ssl-keyfile-password` when the key is encrypted. Both paths point outside the repository. Whichever form serves TLS, set `TLS_ENABLED=1` as well so responses carry `Strict-Transport-Security` (see [Security](#security)); `python -m app` reads the same key material from `TLS_CERT_FILE` and `TLS_KEY_FILE`.

`python -m app` also honours `PORT` (default `8000`), so a run that needs another port uses `PORT=9000 python -m app`; the bind host stays `127.0.0.1`. The TLS tests use it to spawn the service on a port they reserved. `/health` answers `GET` only — a `HEAD` request (`curl -I`) is refused `405` — so response headers are inspected with `curl -sD - -o /dev/null http://127.0.0.1:8000/health`.

A half-configured TLS pair fails closed. Setting only one of `TLS_CERT_FILE` and `TLS_KEY_FILE` makes `python -m app` print a message naming the variable that is missing and exit non-zero before it binds — it never falls back to serving cleartext.

## Security

Five controls are configured across the service: three — security headers, CORS and rate limiting — are mounted by the single `install_security(app)` call in `app/main.py`, input validation is applied by the request models and the validation handler in that same file, and HTTPS is served by the `python -m app` launcher (see [Run](#run)):

- **Security headers** — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` and `X-Permitted-Cross-Domain-Policies: none` on every response, plus `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. The CSP is omitted on `/docs`, `/redoc` and `/openapi.json`, which render Swagger UI and ReDoc from inline styles and a CDN script. `Strict-Transport-Security: max-age=31536000; includeSubDomains` is added only when `TLS_ENABLED` says this service is reachable over TLS.
- **CORS** — an exact-match origin allowlist with `GET` and `POST` allowed, the `content-type` request header allowed, credentials off and a 600-second preflight cache. No wildcard and no reflected origin; an unlisted origin receives no `Access-Control-Allow-Origin` and its preflight is answered `400 Disallowed CORS origin`. Preflights are answered before the limiter, so they are not charged to a client's request budget. CORS is a browser read restriction, not an access control: the endpoints themselves are unchanged.
- **Rate limiting** — a fixed window per client address, bounded globally and more tightly on `POST /login`, the only route that verifies a password. Over the bound the service answers `429` with `Retry-After`. The client address is the socket peer unless `TRUST_PROXY_HOPS` declares otherwise. Counters live in process memory, so a multi-instance deployment enforces the limit per instance and resets it on restart.
- **Input validation** — request bodies are validated at the model before any handler runs: a syntactically valid e-mail address and an 8-to-128-character password on `/users` and `/login`; a 1-to-200-character name, a finite price in `0..1000000000` and a stock in `0..1000000000` on `/products`; a 1-to-64-character `product_id` and a `quantity` of at most `1000000` on `/orders`. A non-positive `quantity` keeps its own `400 quantity must be positive`.
- **HTTPS** — optionally served in process from operator-supplied key material (see [Run](#run)). With TLS configured, a plaintext request to that port fails the handshake; there is no redirect and no second listener in cleartext.

### Environment variables

| Variable | Default | Effect |
|---|---|---|
| `CORS_ALLOWED_ORIGINS` | empty | Comma-separated exact-match origin allowlist, read once at start. Empty permits no cross-origin browser origin. No wildcard. |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed-window length in seconds for both limiters — the global bound and the tighter `POST /login` bound — so raising it to `3600` also confines `/login` to 10 attempts an hour. |
| `RATE_LIMIT_MAX` | `1000` | Requests per client address per window. |
| `AUTH_RATE_LIMIT_MAX` | `10` | Tighter bound applied to `POST /login`, the only route that verifies a password. |
| `RATE_LIMIT_MAX_TRACKED` | `10000` | Cap on tracked limiter buckets (up to one per client address per limiter); least-recently-used buckets are evicted at the cap, so a new client is never refused entry and the map cannot grow without bound. |
| `TRUST_PROXY_HOPS` | `0` | Proxy hops the operator controls. At `0` the client address is the socket peer, which is the spoof-resistant default; set it only when a proxy you control appends to `X-Forwarded-For`. It does not gate HSTS. |
| `TLS_ENABLED` | unset | Set to `1` to declare that this process is reachable over TLS, whether served in-process or through a terminating proxy. It is the sole switch that enables `Strict-Transport-Security`; leave it unset and no transport is asserted. |
| `TLS_CERT_FILE` | unset | Path to the certificate chain, outside the repository. |
| `TLS_KEY_FILE` | unset | Path to the private key, outside the repository. |
| `TLS_KEY_PASSWORD` | unset | Passphrase for an encrypted key. (The Node service spells the same setting `TLS_KEY_PASSPHRASE`.) |
| `PORT` | `8000` | Port `python -m app` binds on `127.0.0.1`; a non-integer or out-of-range value makes `python -m app` print the offending value and exit non-zero before it binds. |

Every variable above defaults to the behaviour the service had before these controls existed, except the rate limits: those apply by default, because a control that is off unless configured is not a delivered control. The rate limits, `TRUST_PROXY_HOPS`, `TLS_ENABLED` and `TLS_KEY_PASSWORD` are read per request or per start without a code change; only the CORS allowlist is fixed at start-up, so changing it needs a restart.

### Refusal envelopes

The controls add exactly two response envelopes:

- `429` with `{"detail":"too many requests"}` and a `Retry-After` header naming the seconds to wait.
- `422` with `{"detail":[{"loc":[…],"msg":"…","type":"…"}]}` for a request body that fails validation. It deliberately reports only which field failed, why and under which rule — it never echoes the submitted value, because on `/users` and `/login` that value is the password.

The existing `400`, `401`, `404` and `409` bodies are unchanged.

### Behaviour changes for existing clients

Two refusals change, both because `/users` and `/login` share one request model:

- A registration password shorter than 8 characters, or longer than 128, now answers `422` instead of `201`.
- `POST /login` with a syntactically invalid e-mail address, or with a password outside those bounds, now answers `422` instead of `401`. A well-formed e-mail address with the wrong password still answers `401 {"detail":"invalid credentials"}`.

Treat any refusal on `/login` as "not authenticated" rather than keying on `401` alone.

### Runtime floor

Python 3.11 or later: the pinned `fastapi==0.165.0` and `starlette==1.10.0` both require it.

### Key custody

The certificate and private key are supplied per launch through `TLS_CERT_FILE` and `TLS_KEY_FILE` and must never be committed. They belong outside the repository; this service's `.gitignore` excludes `*.pem`, `*.key`, `*.crt`, `*.p12` and `.env` so stray key material cannot be added by accident. Issuance, renewal and custody of a real certificate, and the choice to terminate TLS in a fronting proxy instead (in which case set `TLS_ENABLED` so the header set still asserts TLS while this process serves plaintext behind that proxy), remain deployment obligations.

## Existing tests
`pytest -q`

The three HTTPS cases need `openssl` on `PATH`, because they mint a throwaway certificate; without it those three cases skip instead of running, which is why a run on a machine without it reports them as skipped.

## Deliberate analysis gaps
The suite exercises individual routes through FastAPI TestClient, and the three HTTPS cases in `tests/test_tls.py` cover the transport control at process level by spawning `python -m app` behind a real TLS listener. It does not yet prove a real HTTP customer purchase journey from a separately running service, nor a browser/storefront journey. Important untested behaviour includes duplicate registration, stock decrement across the complete workflow and a non-zero computed order total — only the zero-priced total is asserted.
