"""Server-side security controls for the Customer Orders API.

This module is the service's single mount point for three of its named security
controls: the response security-header set, the CORS origin policy, and per-client
rate limiting. Input validation lives on the request models in ``app.main`` and
HTTPS in ``app.__main__``; nothing here duplicates either.

``Strict-Transport-Security`` is gated on ``TLS_ENABLED`` and on nothing else.
``TRUST_PROXY_HOPS`` deliberately never gates it: an operator may set proxy hops
purely so the limiter keys on the real client, and treating that as a TLS
assertion would make the service claim a transport it does not serve.

Every setting this module reads — the CORS options Starlette needs at construction
time included — is resolved once, when :func:`install_security` mounts the controls,
and handed to the middleware that uses it. Nothing on the request path reads the
environment or parses a number, so a changed setting takes effect on the next start
rather than on the next request.
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections import OrderedDict
from typing import Any

from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import Headers
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

__all__ = [
    "RateLimitMiddleware",
    "SecurityHeadersMiddleware",
    "cors_options",
    "install_security",
    "reset_rate_limits",
]


# --- environment readers ---------------------------------------------------

# The largest integer either reader accepts: ``Number.MAX_SAFE_INTEGER`` on the Node side, above
# which that reader falls back because a larger double cannot be told apart from its neighbours.
# Applying the same bound here keeps one value meaning one thing on both services, and makes a
# count above it fall back to the documented default rather than configure a limiter nobody
# intended.
_MAX_SAFE_INTEGER = 2**53 - 1

# The longest window this service accepts, in seconds. The Node reader rejects a window above
# ``MAX_RATE_LIMIT_WINDOW_MS`` (2**31-1 milliseconds), so 2147483 s — whose millisecond value is
# 2147483000 — is the largest whole second inside that ceiling and 2147484 s is outside it. Both
# services therefore accept exactly the same set of windows, and a longer one falls back to the
# documented default instead of configuring a window that never rolls over.
_MAX_RATE_LIMIT_WINDOW_SECONDS = (2**31 - 1) // 1000

# A whole-number setting is a run of ASCII decimal digits and nothing else. ``[0-9]`` rather than
# ``\d`` because Python's ``\d`` is Unicode-aware and matches a decimal digit of any script, which
# is precisely the divergence being closed: ``int()`` takes ``"+5"``, ``"1_000"`` and ``"١٢"``, and
# the Node reader for the same variables accepts none of them, so one shared value could configure
# two different controls — ``TRUST_PROXY_HOPS="+1"`` would hand this limiter a caller-supplied
# forwarding entry while the other service stayed on the socket peer.
_ASCII_DIGITS = re.compile(r"[0-9]+")


def _int_env(
    name: str, default: int, minimum: int = 0, maximum: int = _MAX_SAFE_INTEGER
) -> int:
    """Read an integer setting, falling back to ``default`` when absent or unusable.

    The whole trimmed value must be a run of ASCII decimal digits, which is the acceptance the
    Node reader applies to the same names: a leading ``+``, digit-group underscores and non-ASCII
    digits are refused here as they are there, so a shared variable cannot mean two things.

    An unparsable or blank value and a value below ``minimum`` both behave exactly as
    if the variable were unset. Falling back to ``default`` rather than to the floor
    is what stops a setting from becoming a different control: a floor one character
    away from a typo would leave a one-bucket store or a near deny-all limiter in
    place of the documented bound, silently and in the opposite direction to the one
    the operator intended. A value above ``maximum`` also falls back to ``default``,
    for a setting whose range the control cannot honour; ``maximum`` defaults to the
    largest integer both readers accept, and a run whose significant digits outnumber
    ``maximum``'s own is refused before conversion rather than handed to ``int()``,
    which refuses a decimal string past its own conversion limit — and this reader runs
    at import time, where the documented behaviour is a fallback rather than an exception.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    text = raw.strip()
    if not _ASCII_DIGITS.fullmatch(text):
        return default
    # Leading zeros carry no magnitude, so they are counted out before the length test: the Node
    # reader converts the whole run with Number.parseInt, which makes 4300 zeros followed by "2"
    # the number 2, and refusing that run here on its total length would make one shared value
    # mean two things on the two services. What is bounded is the significant digits — a run with
    # more of them than ``maximum`` has cannot be inside the range, so it falls back here instead
    # of reaching int(). Every maximum this module passes is at most the sixteen digits of
    # _MAX_SAFE_INTEGER, far inside CPython's own 4300-digit conversion limit, so int() never
    # sees a run it refuses.
    digits = text.lstrip("0") or "0"
    if len(digits) > len(str(maximum)):
        return default
    value = int(digits, 10)
    if value < minimum:
        return default
    if value > maximum:
        return default
    return value


def _allowed_origins() -> list[str]:
    """Return the exact-match CORS origin allowlist.

    Unset or blank means no cross-origin origin is permitted, which is the
    fail-closed default: a wildcard or a reflected origin would let any page read
    the API's responses. A ``*`` entry is dropped instead of passed through, because
    Starlette reads ``"*"`` in ``allow_origins`` as allow-every-origin: an entry that
    is meant to match no origin would otherwise become a wildcard policy on every
    response.
    """
    raw = os.environ.get("CORS_ALLOWED_ORIGINS", "")
    return [
        entry
        for entry in (raw_entry.strip() for raw_entry in raw.split(","))
        if entry and entry != "*"
    ]


def cors_options() -> dict[str, Any]:
    """Return the CORS options this service mounts, resolved from the environment.

    The allowlist is matched exactly, so an origin outside it receives no
    ``Access-Control-Allow-Origin`` and an unset variable permits no cross-origin
    origin at all. ``allow_headers`` names the one request header the service requires.

    Starlette unions that list, spelled as given, with its own Title-Case
    CORS-safelisted set — ``{"Accept", "Accept-Language", "Content-Language",
    "Content-Type"}`` — and lowercases the union only afterwards, for its
    request-header check. That union is the framework's admission test, not what the
    caller is told: :class:`_DeclaredAllowHeadersCORSMiddleware` answers a preflight
    with the configured list alone, so the advertised policy is the policy this
    service declares.

    A builder rather than a module constant because the values are read from the
    environment when the app is built, which is the moment Starlette needs the
    options.
    """
    return {
        "allow_origins": _allowed_origins(),
        "allow_methods": ["GET", "POST"],
        "allow_headers": ["content-type"],
        "allow_credentials": False,
        "max_age": 600,
    }


class _DeclaredAllowHeadersCORSMiddleware(CORSMiddleware):
    """Advertise the configured allow-headers list instead of Starlette's union.

    Starlette answers a preflight with every name in its CORS-safelisted set unioned
    with the configured list, which advertises more than this service's policy
    grants: those names are safelisted, so a browser may send them without a
    preflight at all and claiming them buys nothing. Only the advertised value is
    narrowed — the framework's request-header check keeps the union, so a preflight
    that asks for a safelisted name is still accepted.

    A subclass rather than a hand-written middleware, so preflight parsing, the deny
    path and ``Vary`` stay the framework's.
    """

    def __init__(self, app: ASGIApp, **options: Any) -> None:
        declared = options.get("allow_headers", ())
        self._declared_allow_headers = ", ".join(declared)
        super().__init__(app, **options)

    def preflight_response(self, request_headers: Headers) -> Response:
        response = super().preflight_response(request_headers)
        response.headers["access-control-allow-headers"] = self._declared_allow_headers
        return response


# The only spellings that declare TLS. Every other value — blank, ``"0"``,
# ``"false"``, ``"no"``, ``"off"``, or a stray one such as ``"2"`` — reads as not over
# TLS, so a listener answering plaintext can never assert a transport it does not
# serve.
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _tls_enabled() -> bool:
    """Whether this service is reachable over TLS, per the operator's declaration.

    Only an explicit truthy spelling enables it. Reading any unrecognised value as
    "on" would make a cleartext listener assert ``Strict-Transport-Security``, which
    is the harm the gate exists to prevent: a browser that stores the policy refuses
    the working URL for its whole duration.
    """
    return os.environ.get("TLS_ENABLED", "").strip().lower() in _TRUTHY


# --- security headers ------------------------------------------------------

_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'"

_HSTS_VALUE = "max-age=31536000; includeSubDomains"

# FastAPI serves these itself: Swagger UI and ReDoc load inline styles and a CDN script, and the
# OAuth2 redirect page is one inline script, so ``default-src 'none'`` would break them. They are
# the only routes exempt from the policy.
_CSP_EXEMPT_PATHS = frozenset({"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"})

_STATIC_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
    ("Cache-Control", "no-store"),
)


class SecurityHeadersMiddleware:
    """Apply the response security-header set to every response, refusals included.

    Added last in :func:`install_security`, so it is the outermost user middleware:
    the headers reach a 200, a 201, a 400, a 404, a 422, a 429 and Starlette's own
    plain-text CORS refusals alike.

    A pure ASGI wrapper, for two reasons. The set is appended to the
    ``http.response.start`` message as it passes, so the response path gains no
    request object, no memory stream, no task group and no spawned task. And a 500
    produced by an unhandled exception is written here rather than left to the
    framework: Starlette builds ``ServerErrorMiddleware`` outside every user
    middleware, so a response that middleware wrote for an exception would leave
    without the set — the one response class most likely to be framed or cached.
    What this sends is exactly the framework's own default, status and body
    included, and the exception is re-raised unchanged so the server still logs the
    traceback.
    """

    def __init__(self, app: ASGIApp, *, tls_enabled: bool) -> None:
        self.app = app
        static = tuple(
            (name.lower().encode("latin-1"), value.encode("latin-1"))
            for name, value in _STATIC_SECURITY_HEADERS
        )
        transport = (
            ((b"strict-transport-security", _HSTS_VALUE.encode("latin-1")),)
            if tls_enabled
            else ()
        )
        # Two complete sets, built once: the header block of a response is the only
        # thing the request path touches, so nothing is assembled or encoded there.
        self._headers_with_csp = (
            static
            + transport
            + ((b"content-security-policy", _CONTENT_SECURITY_POLICY.encode("latin-1")),)
        )
        self._headers_without_csp = static + transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = (
            self._headers_without_csp
            if scope["path"] in _CSP_EXEMPT_PATHS
            else self._headers_with_csp
        )
        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message = {**message, "headers": [*message["headers"], *headers]}
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:
            # Body already on the wire: the status line is gone, so re-raising is all
            # that is left. Before it, answer with the framework's own 500 and the
            # set. `except Exception` is what leaves a cancellation untouched, because
            # a cancellation derives from `BaseException`; the re-raise is what lets
            # the server log the traceback.
            if not started:
                await PlainTextResponse("Internal Server Error", status_code=500)(
                    scope, receive, send_with_headers
                )
            raise


# --- rate limiting ---------------------------------------------------------

_GLOBAL_SCOPE = "global"
_AUTH_SCOPE = "auth"
_LOGIN_PATH = "/login"
_UNKNOWN_CLIENT = "unknown"

# The key a request is counted under when the address in its scope was substituted from the caller's
# forwarding header. Every request through an undeclared proxy shares this one bucket, which is what
# the default really means once a server in front of the application rewrites the address: the bound
# stays enforced, and the caller cannot mint a bucket per request by varying the header. A name
# rather than an address, so it cannot collide with a peer that reports one.
_FORWARDED_CLIENT = "forwarded"

# The most proxy hops this service trusts, the same ceiling the Node service applies. A
# chain longer than this cannot be verified by an operator, and past it the positional
# pick lands on an entry the caller supplied: the header is caller-controlled, so a
# declared count larger than the real chain hands the counter's key to whoever padded
# the header.
_MAX_TRUST_PROXY_HOPS = 10

# Requests between sweeps of the bucket map. A client that comes back is counted in a
# fresh bucket on its next request anyway — ``_hit`` replaces an entry whose window
# index has moved on — so the buckets the sweep reaps are the ones nobody returns to,
# and running that scan once per thousand requests keeps it off the other 999.
_SWEEP_INTERVAL = 1000

# Buckets keyed by (client key, scope) and holding (window seconds, window index,
# count). Least recently used at the front, so eviction at the cap is O(1).
_buckets: "OrderedDict[tuple[str, str], tuple[int, int, int]]" = OrderedDict()
_requests_since_sweep = 0


def _header(scope: Scope, name: bytes) -> str:
    """Return every field of the request header ``name``, comma-joined, or "" when absent.

    ``name`` is lowercase bytes, the form a raw ASGI scope carries header names in:
    comparing against it directly avoids building a header mapping for a lookup the
    limiter may not even need.

    Repeated fields are joined rather than the first one being returned: a repeated
    header field is valid HTTP that both h11 and the ASGI scope keep separate, so a
    proxy that appends its own ``x-forwarded-for`` field leaves the caller's field
    first and reading only that one lets a caller choose the counter's key by varying
    it per request. Joining them presents the list a proxy chain produces, which is
    the value Express's normalised header carries for the same request.
    """
    return ",".join(
        value.decode("latin-1") for key, value in scope["headers"] if key.lower() == name
    )


# Whether the substitution warning has already been printed. One line per process names the fix
# once; a line per request would flood the output of a service that is otherwise serving correctly.
_forwarded_client_warned = False


def _warn_forwarded_client() -> None:
    """Warn once, on stderr, that the client address came from a caller-supplied header.

    A single ``print`` rather than a logging framework, because this service has none and the
    operator needs the remedy rather than an event stream. Every remedy is named because each suits
    a different launch: the primary entrypoint switches uvicorn's rewrite off itself, while the
    explicit ``uvicorn app.main:app`` form takes the flag or the empty allow-list.
    """
    global _forwarded_client_warned
    if _forwarded_client_warned:
        return
    _forwarded_client_warned = True
    print(
        "warning: the client address for rate limiting was taken from X-Forwarded-For, which the"
        " caller supplies: a server in front of this application replaced the socket peer before"
        " any application middleware ran. Every request through it now shares one rate-limit"
        " bucket while TRUST_PROXY_HOPS is 0. Start the service as `python -m app`, pass uvicorn"
        ' --no-proxy-headers, or set FORWARDED_ALLOW_IPS="" to key each client on its own socket'
        " peer again.",
        file=sys.stderr,
    )


def _client_key(scope: Scope, trust_proxy_hops: int) -> str:
    """Resolve the address the counter is keyed on.

    The socket peer is the default. A forwarding header is caller-supplied and
    trivially spoofed, so it is consulted only when the operator declares how many
    proxy hops sit in front: keying on it unconditionally would let one client
    mint unlimited counters. With ``TRUST_PROXY_HOPS`` set, the entry that many
    hops from the right is the address the outermost trusted proxy observed.

    When the header carries fewer entries than the declared hops it is not trusted
    at all and the socket peer is used: an under-supplied header is as
    caller-controlled as an over-supplied one, so a caller that leaves hops out of
    it cannot pick the key either.

    A substituted address is recognisable without trusting the header at all. An
    established connection always carries a peer port, and a server that rewrites the
    address from ``X-Forwarded-For`` loses it — uvicorn's proxy-header handling sets it
    to ``0`` — so with no proxy declared an address that carries no port while a
    forwarded field is present was never observed on the wire. Every such request is
    counted on one shared key instead: the default's bound stays enforced whatever the
    caller writes, and a caller cannot mint a bucket per request. That rewrite cannot be
    switched off from inside the application, so the first such request also emits the
    one warning that names how to restore per-client keying.
    """
    client = scope.get("client")
    peer = client[0] if client else ""
    if trust_proxy_hops > 0:
        parts = [
            part.strip()
            for part in _header(scope, b"x-forwarded-for").split(",")
            if part.strip()
        ]
        if len(parts) >= trust_proxy_hops:
            return parts[len(parts) - trust_proxy_hops]
    elif peer and not client[1] and _header(scope, b"x-forwarded-for"):
        _warn_forwarded_client()
        return _FORWARDED_CLIENT
    return peer or _UNKNOWN_CLIENT


def _sweep(now: float) -> None:
    """Drop buckets whose window has already elapsed."""
    for key in [key for key, entry in _buckets.items() if int(now // entry[0]) != entry[1]]:
        del _buckets[key]


def _count_request() -> None:
    """Advance the request counter driving the periodic sweep."""
    global _requests_since_sweep
    _requests_since_sweep += 1
    if _requests_since_sweep >= _SWEEP_INTERVAL:
        _requests_since_sweep = 0
        _sweep(time.monotonic())


def _hit(
    client_key: str,
    scope: str,
    limit: int,
    window_seconds: int,
    now: float,
    max_tracked: int,
) -> int | None:
    """Count one request against a bucket, returning the retry delay when over the limit."""
    key = (client_key, scope)
    window_index = int(now // window_seconds)
    entry = _buckets.get(key)
    # A bucket recorded under a different window length is treated as absent: two app
    # instances built in one process share this store and may not share a window.
    if entry is None or entry[0] != window_seconds or entry[1] != window_index:
        if entry is None:
            # An unbounded per-address map would let a flood of source addresses
            # exhaust memory through the limiter's own bookkeeping. At the cap —
            # RATE_LIMIT_MAX_TRACKED, whose floor is 2 because the global and the
            # POST /login counters share this one map — the least recently used
            # buckets go, so a new client is never refused entry; the only cost is
            # that an evicted client's window restarts, which happens solely under
            # address-space pressure no single client can create.
            while len(_buckets) >= max_tracked:
                _buckets.popitem(last=False)
        count = 1
    else:
        count = entry[2] + 1
    _buckets[key] = (window_seconds, window_index, count)
    _buckets.move_to_end(key)
    if count > limit:
        return max(1, window_seconds - int(now) % window_seconds)
    return None


class RateLimitMiddleware:
    """Bound request volume per client address, with a tighter bound on ``POST /login``.

    ``POST /login`` is the only route that verifies a password, so it carries its
    own, tighter counter; both bounds are checked for a login request, the global
    one first.

    A pure ASGI wrapper: it reads the method, the path and the peer from the scope,
    decides before the app is called, and either sends its own 429 or hands the
    scope straight on. A ``BaseHTTPMiddleware`` subclass would put a cached request,
    a memory-object stream, a task group and a spawned task in front of every
    response — and a nested task group per body read — to keep one counter.

    Cross-origin preflights never reach this middleware, because ``CORSMiddleware``
    is added outside it and answers them itself.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        window_seconds: int,
        limit: int,
        auth_limit: int,
        max_tracked: int,
        trust_proxy_hops: int,
    ) -> None:
        self.app = app
        self._window_seconds = window_seconds
        self._limit = limit
        self._auth_limit = auth_limit
        self._max_tracked = max_tracked
        self._trust_proxy_hops = trust_proxy_hops

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        now = time.monotonic()
        client_key = _client_key(scope, self._trust_proxy_hops)
        retry_after = _hit(
            client_key,
            _GLOBAL_SCOPE,
            self._limit,
            self._window_seconds,
            now,
            self._max_tracked,
        )
        if (
            retry_after is None
            and scope["method"] == "POST"
            and scope["path"] == _LOGIN_PATH
        ):
            retry_after = _hit(
                client_key,
                _AUTH_SCOPE,
                self._auth_limit,
                self._window_seconds,
                now,
                self._max_tracked,
            )
        _count_request()
        if retry_after is not None:
            # The header middleware is outermost, so this refusal still leaves
            # carrying the full security-header set; nothing is added here.
            response = JSONResponse(
                {"detail": "too many requests"},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


# --- installation ----------------------------------------------------------

def install_security(app) -> None:
    """Mount the header set, the CORS policy and the limiter on a FastAPI app.

    Middleware is added in reverse execution order because Starlette composes it
    so the last one added is the outermost. The resulting request path is:
    security headers, then CORS (which answers preflight itself), then the
    limiter, then the router. The header middleware being outermost is what puts
    the set on a limiter's 429 as well as on a successful response, and CORS
    sitting outside the limiter is what keeps preflights off the client's budget.

    Every setting is resolved here, once, and handed to the middleware that uses
    it, so a change takes effect on the next start.
    """
    # A count may be 0: an operator's deliberate refuse-everything, which the Node
    # service honours too. Anything below the floor falls back to the documented
    # default rather than to the floor, and the tracked cap's floor is 2 because the
    # global and the POST /login counters share one map — below that they would
    # evict each other on every request, so neither bound could ever trip.
    #
    # Every numeric setting goes through _int_env, so it accepts a run of ASCII decimal
    # digits only — no leading "+", no digit-group "_" and no non-ASCII digit — and a
    # value means the same thing here as in the Node service. Each is also bounded at
    # both ends of its own range: a count above the largest integer both readers accept
    # falls back, and so does a window above 2147483 s, the largest whole second inside
    # the Node reader's 2**31-1 ms ceiling.
    app.add_middleware(
        RateLimitMiddleware,
        window_seconds=_int_env(
            "RATE_LIMIT_WINDOW_SECONDS",
            60,
            minimum=1,
            maximum=_MAX_RATE_LIMIT_WINDOW_SECONDS,
        ),
        limit=_int_env("RATE_LIMIT_MAX", 1000, minimum=0),
        auth_limit=_int_env("AUTH_RATE_LIMIT_MAX", 10, minimum=0),
        max_tracked=_int_env("RATE_LIMIT_MAX_TRACKED", 10000, minimum=2),
        trust_proxy_hops=_int_env(
            "TRUST_PROXY_HOPS", 0, minimum=0, maximum=_MAX_TRUST_PROXY_HOPS
        ),
    )
    app.add_middleware(_DeclaredAllowHeadersCORSMiddleware, **cors_options())
    app.add_middleware(SecurityHeadersMiddleware, tls_enabled=_tls_enabled())


def reset_rate_limits() -> None:
    """Forget every counter, the sweep position and the substitution warning.

    The counters are process state and the test process is shared between cases,
    so a suite calls this between cases to start each one from a clean budget. Whether
    the substitution warning has been printed is process state of the same kind, so it
    is forgotten here too: a case that asserts the warning prints depends on it not
    having been printed by whichever case ran before.
    """
    global _forwarded_client_warned, _requests_since_sweep
    _buckets.clear()
    _requests_since_sweep = 0
    _forwarded_client_warned = False
