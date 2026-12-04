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

`--no-proxy-headers` is recommended, not required. Left unflagged, uvicorn rewrites the client address from `X-Forwarded-For` for a request from `127.0.0.1` before any application middleware runs. The service detects that substitution — an address it was handed that way carries no peer port, which an established connection always has — and keys every such request on one shared bucket, so the per-client bound becomes one bound shared by all callers arriving through that rewrite rather than a fresh bucket per caller-supplied value, and the first of those requests prints one warning on stderr naming those remedies. Pass `--no-proxy-headers`, or set `FORWARDED_ALLOW_IPS=""`, and the rewrite never happens: per-client keying holds again and `TRUST_PROXY_HOPS` stays the only switch that lets the limiter read the header (see [Security](#security)).

Add `--ssl-keyfile-password` when the key is encrypted. Both paths point outside the repository. Whichever form serves TLS, set `TLS_ENABLED=1` as well so responses carry `Strict-Transport-Security` (see [Security](#security)); `python -m app` reads the same key material from `TLS_CERT_FILE` and `TLS_KEY_FILE`.

`python -m app` also honours `PORT` (default `8000`), so a run that needs another port uses `PORT=9000 python -m app`; the bind host stays `127.0.0.1`. The TLS tests use it to spawn the service on a port they reserved. `/health` answers `GET` only — a `HEAD` request (`curl -I`) is refused `405` — so response headers are inspected with `curl -sD - -o /dev/null http://127.0.0.1:8000/health`. `python -m app` switches uvicorn's proxy-header handling off itself, so the explicit forms are the only ones where the flag or `FORWARDED_ALLOW_IPS=""` decides whether each client keeps its own bucket.

A half-configured TLS pair fails closed. Setting only one of `TLS_CERT_FILE` and `TLS_KEY_FILE` makes `python -m app` print a message naming the variable that is missing and exit non-zero before it binds — it never falls back to serving cleartext. It does the same for a path that is set but blank, for one that names no readable file, and for a pair that will not load with the given `TLS_KEY_PASSWORD`, naming the variable at fault each time.

## Security

Five controls are configured across the service: three — security headers, CORS and rate limiting — are mounted by the single `install_security(app)` call in `app/main.py`, input validation is applied by the request models and the validation handler in that same file, and HTTPS is served by the `python -m app` launcher (see [Run](#run)):

- **Security headers** — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none` and `Cache-Control: no-store` on every response, plus `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. The CSP is omitted on `/docs`, `/redoc` and `/openapi.json`, which render Swagger UI and ReDoc from inline styles and a CDN script, and on the `/docs/oauth2-redirect` page Swagger UI opens for an OAuth2 callback, whose single inline script the policy would block. `Strict-Transport-Security: max-age=31536000; includeSubDomains` is added only when `TLS_ENABLED` says this service is reachable over TLS.
- **CORS** — an exact-match origin allowlist with `GET` and `POST` allowed, `content-type` as the request header the service requires, credentials off and a 600-second preflight cache. The framework's `CORSMiddleware` unions that list internally with the headers it already safelists for simple requests — which a browser may send without a preflight — and the response names only the configured header, so an allowed preflight answers `Access-Control-Allow-Headers: content-type`. No wildcard and no reflected origin; an unlisted origin receives no `Access-Control-Allow-Origin` and its preflight is answered `400 Disallowed CORS origin`. Preflights are answered before the limiter, so they are not charged to a client's request budget. CORS is a browser read restriction, not an access control: the endpoints themselves are unchanged.
- **Rate limiting** — a fixed window per client address, bounded globally and more tightly on `POST /login`, the only route that verifies a password. Over the bound the service answers `429` with `Retry-After`. The client address is the socket peer unless `TRUST_PROXY_HOPS` declares otherwise. A request whose client address a server in front of the application substituted from `X-Forwarded-For` — uvicorn does that for a loopback peer unless `--no-proxy-headers` or `FORWARDED_ALLOW_IPS=""` is set (see [Run](#run)) — is recognisable by the missing peer port and is counted in one shared bucket for all such requests, so the bound covers them collectively instead of keying on a value the caller chose; the first one also warns once on stderr. Counters live in process memory, so a multi-instance deployment enforces the limit per instance and resets it on restart.
- **Input validation** — request bodies are validated at the model before any handler runs: a syntactically valid e-mail address and an 8-to-128-character password on `/users` and `/login`; a 1-to-200-character name, a finite price in `0..1000000000` and a stock in `0..1000000000` on `/products`; a 1-to-64-character `product_id` and a `quantity` of at most `1000000` on `/orders`. A non-positive `quantity` keeps its own `400 quantity must be positive`.
- **HTTPS** — optionally served in process from operator-supplied key material (see [Run](#run)). With TLS configured, a plaintext request to that port fails the handshake; there is no redirect and no second listener in cleartext.

### Environment variables

| Variable | Default | Effect |
|---|---|---|
| `CORS_ALLOWED_ORIGINS` | empty | Comma-separated exact-match origin allowlist, read once at start. Empty permits no cross-origin browser origin. A `*` entry is dropped rather than passed through, so a wildcard can never become an allow-all policy. |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed-window length in seconds for both limiters — the global bound and the tighter `POST /login` bound — so raising it to `3600` also confines `/login` to 10 attempts an hour. A value that does not parse, falls below its floor of `1`, or exceeds its ceiling of `2147483` — the largest whole second inside the `2**31-1` ms window the Node service accepts — falls back to the default. |
| `RATE_LIMIT_MAX` | `1000` | Requests per client address per window. An explicit `0` refuses every request, deliberately and as the other service does; a value that does not parse or is negative falls back to the default. |
| `AUTH_RATE_LIMIT_MAX` | `10` | Tighter bound applied to `POST /login`, the only route that verifies a password. An explicit `0` refuses every login, and a value that does not parse or is negative falls back to the default. |
| `RATE_LIMIT_MAX_TRACKED` | `10000` | Cap on tracked limiter buckets (up to one per client address per limiter); least-recently-used buckets are evicted at the cap, so a new client is never refused entry and the map cannot grow without bound. Its floor is `2`, because the global and the login counter share one map, and a value that does not parse or falls below it falls back to the default. |
| `TRUST_PROXY_HOPS` | `0` | Proxy hops the operator controls, bounded to `0`–`10` — the same range the Node service accepts — because a chain longer than that cannot be verified by an operator and past the ceiling the positional pick would land on an entry the caller supplied; a value outside the range falls back to the default `0`. At `0` the client address is the socket peer, which is the spoof-resistant default; set it only when a proxy you control appends to `X-Forwarded-For`. When the header carries fewer entries than the declared hops it is not trusted at all and the socket peer is used, so the key is never taken from caller-controlled data. At `0`, a request whose client address a server in front of the application substituted from `X-Forwarded-For` is counted in one shared bucket with every other such request rather than on the caller's value — uvicorn substitutes it for a loopback peer unless `--no-proxy-headers` or `FORWARDED_ALLOW_IPS=""` is set (see [Run](#run)), and `python -m app` switches that substitution off itself. It does not gate HSTS. |
| `TLS_ENABLED` | unset | Set to `1` to declare that this process is reachable over TLS, whether served in-process or through a terminating proxy. It is the sole switch that enables `Strict-Transport-Security`; leave it unset and no transport is asserted. Only `1`, `true`, `yes` and `on`, in any case, enable it — every other value, `0`, `false`, `no` and `off` included, leaves HSTS off. |
| `TLS_CERT_FILE` | unset | Path to the certificate chain, outside the repository. |
| `TLS_KEY_FILE` | unset | Path to the private key, outside the repository. |
| `TLS_KEY_PASSWORD` | unset | Passphrase for an encrypted key. (The Node service spells the same setting `TLS_KEY_PASSPHRASE`.) |
| `PORT` | `8000` | Port `python -m app` binds on `127.0.0.1`; a non-integer or out-of-range value makes `python -m app` print the offending value and exit non-zero before it binds. |

Every variable above defaults to the behaviour the service had before these controls existed, except the rate limits: those apply by default, because a control that is off unless configured is not a delivered control. All of them are read once — the launcher's at process start, the rest when the app is built from them — so a change takes effect on the next start and no request re-reads the environment.

The rate-limit settings and `TRUST_PROXY_HOPS` accept a run of ASCII decimal digits only: a leading `+`, digit-group underscores (`1_000`) and non-ASCII digits are not parsed and fall back to the documented default, so a value means the same thing here as in the Node service, which reads the two integer settings the services share — `RATE_LIMIT_MAX` and `TRUST_PROXY_HOPS` — by the same rule and states the windows in milliseconds instead (`RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_AUTH_WINDOW_MS`), which is why the `RATE_LIMIT_WINDOW_SECONDS` row above gives its ceiling as `2147483`, the largest whole second inside the `2**31-1` ms window that service accepts. `PORT` is the launcher's own setting and its own row states how it is parsed.

### Refusal envelopes

The controls add exactly two response envelopes:

- `429` with `{"detail":"too many requests"}` and a `Retry-After` header naming the seconds to wait.
- `422` with `{"detail":[{"loc":[…],"msg":"…","type":"…"}]}` for a request body that fails validation. It deliberately reports only which field failed, why and under which rule — it never echoes the submitted value, because on `/users` and `/login` that value is the password.

The existing `400`, `401`, `404` and `409` bodies are unchanged.

### Behaviour changes for existing clients

Four changes reach existing clients, all but the third because `/users` and `/login` share one request model:

- A registration password shorter than 8 characters, or longer than 128, now answers `422` instead of `201`.
- `POST /login` with a syntactically invalid e-mail address, or with a password outside those bounds, now answers `422` instead of `401`. A well-formed e-mail address with the wrong password still answers `401 {"detail":"invalid credentials"}`.
- Every `422` body now carries only `loc`, `msg` and `type`: the `input`, `ctx` and `url` members FastAPI returned previously are gone, so a client that read them must stop.
- A registration address is normalised before it is stored and echoed, because the shared request model types `email` as `EmailStr`: the domain is lower-cased and the local part keeps its case, so `POST /users` with `"email":"A@Example.COM"` answers `201` whose `email` member is `A@example.com`. Two addresses that differ only in the case of their domain are therefore one account — registering the second answers `409 {"detail":"email already registered"}` where it previously answered `201`.

Treat any refusal on `/login` as "not authenticated" rather than keying on `401` alone.

### Runtime floor

Python 3.11 or later: the pinned `fastapi==0.165.0` and `starlette==1.10.0` both require it.

### Key custody

The certificate and private key are supplied per launch through `TLS_CERT_FILE` and `TLS_KEY_FILE` and must never be committed. They belong outside the repository; this service's `.gitignore` excludes `*.pem`, `*.key`, `*.crt`, `*.p12` and `.env` so stray key material cannot be added by accident. Issuance, renewal and custody of a real certificate, and the choice to terminate TLS in a fronting proxy instead (in which case set `TLS_ENABLED` so the header set still asserts TLS while this process serves plaintext behind that proxy), remain deployment obligations.

## Existing tests
`pytest -q`

`tests/test_tls.py` holds six HTTPS cases and skips as a whole without `openssl` on `PATH`: five of them mint a throwaway certificate — two of those under a passphrase — and the sixth asserts the launcher's refusal of a bad TLS path without minting one, so a run on a machine without `openssl` reports all six as skipped instead of running them.

## Deliberate analysis gaps
The suite exercises individual routes through FastAPI TestClient, and the six HTTPS cases in `tests/test_tls.py` cover the transport control at process level by spawning `python -m app`: three serve a real TLS listener — the handshake, its HSTS header and the health body; the plaintext request to that same port refused while the listener stays up; and an encrypted key served when `TLS_KEY_PASSWORD` carries its passphrase — and three assert the launcher's fail-closed refusal of a half-configured pair, of a blank or unreadable path, or of an encrypted key with no `TLS_KEY_PASSWORD`, all before anything binds, the last of them with a terminal attached to the child's stdin so that the absence of OpenSSL's passphrase prompt is observed rather than assumed. The limiter's client-address resolution is asserted with a forwarded header against a live listener in `tests/test_rate_limit_client_key.py`, and at resolver level by `test_client_key_resolves_the_address_the_proxy_declaration_names` in `tests/test_security.py`, but no real proxy is bound in the suite, so the limit a proxy-fronted deployment actually enforces is the operator's to verify. It does not yet prove a real HTTP customer purchase journey from a separately running service, nor a browser/storefront journey. Important untested behaviour includes duplicate registration, stock decrement across the complete workflow and a non-zero computed order total — only the zero-priced total is asserted.
