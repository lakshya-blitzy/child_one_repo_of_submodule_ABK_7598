"""Server-side security controls for the Customer Orders API.

This module is the service's single mount point for three of its named security
controls: the response security-header set, the CORS origin policy, and per-client
rate limiting. Input validation lives on the request models in ``app.main`` and
HTTPS in ``app.__main__``; nothing here duplicates either.

``Strict-Transport-Security`` is gated on ``TLS_ENABLED`` and on nothing else.
``TRUST_PROXY_HOPS`` deliberately never gates it: an operator may set proxy hops
purely so the limiter keys on the real client, and treating that as a TLS
assertion would make the service claim a transport it does not serve.

CORS options are read when :func:`install_security` runs, because Starlette needs
them at construction time; the header set and the rate limits are read per
request so an operator (or a test) can change them without a restart.
"""

from __future__ import annotations

import os
import time
from collections import OrderedDict

from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

__all__ = [
    "RateLimitMiddleware",
    "SecurityHeadersMiddleware",
    "install_security",
    "reset_rate_limits",
]


# --- environment readers ---------------------------------------------------

def _int_env(name: str, default: int, minimum: int = 0) -> int:
    """Read an integer setting, falling back to ``default`` when absent or malformed.

    The fallback is what keeps a mistyped value from taking the service down or
    turning a control into a deny-all: an unparsable or blank value behaves
    exactly as if the variable were unset, and a value below ``minimum`` is
    clamped to that floor rather than inverted.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if value < minimum:
        return minimum
    return value


def _allowed_origins() -> list[str]:
    """Return the exact-match CORS origin allowlist.

    Unset or blank means no cross-origin origin is permitted, which is the
    fail-closed default: a wildcard or a reflected origin would let any page read
    the API's responses.
    """
    raw = os.environ.get("CORS_ALLOWED_ORIGINS", "")
    return [entry.strip() for entry in raw.split(",") if entry.strip()]


def _tls_enabled() -> bool:
    """Whether this service is reachable over TLS, per the operator's declaration.

    Read per request rather than once at import so the switch takes effect
    without a restart. ``"0"``/``"false"`` (any case) and blank mean "not over
    TLS"; every other value means it is.
    """
    return os.environ.get("TLS_ENABLED", "").strip().lower() not in ("", "0", "false")


# --- security headers ------------------------------------------------------

_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'"

_HSTS_VALUE = "max-age=31536000; includeSubDomains"

# FastAPI serves these three itself: Swagger UI and ReDoc load inline styles and a
# CDN script, so ``default-src 'none'`` would break the pages. They are the only
# routes exempt from the policy.
_CSP_EXEMPT_PATHS = frozenset({"/docs", "/redoc", "/openapi.json"})

_STATIC_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply the response security-header set to every response, refusals included.

    Added last in :func:`install_security`, so it is the outermost user middleware
    and the headers reach a 200, a 201, a 400, a 404, a 422, a 429 and Starlette's
    own plain-text CORS refusals alike.
    """

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        response: Response = await call_next(request)
        for name, value in _STATIC_SECURITY_HEADERS:
            response.headers[name] = value
        if request.url.path not in _CSP_EXEMPT_PATHS:
            response.headers["Content-Security-Policy"] = _CONTENT_SECURITY_POLICY
        if _tls_enabled():
            response.headers["Strict-Transport-Security"] = _HSTS_VALUE
        return response


# --- rate limiting ---------------------------------------------------------

_GLOBAL_SCOPE = "global"
_AUTH_SCOPE = "auth"
_LOGIN_PATH = "/login"
_UNKNOWN_CLIENT = "unknown"

_SWEEP_INTERVAL = 1000

# Buckets keyed by (client key, scope) and holding (window seconds, window index,
# count). Least recently used at the front, so eviction at the cap is O(1).
_buckets: "OrderedDict[tuple[str, str], tuple[int, int, int]]" = OrderedDict()
_requests_since_sweep = 0


def _client_key(request: Request) -> str:
    """Resolve the address the counter is keyed on.

    The socket peer is the default. A forwarding header is caller-supplied and
    trivially spoofed, so it is consulted only when the operator declares how many
    proxy hops sit in front: keying on it unconditionally would let one client
    mint unlimited counters. With ``TRUST_PROXY_HOPS`` set, the entry that many
    hops from the right is the address the outermost trusted proxy observed.
    """
    peer = request.client.host if request.client is not None else ""
    hops = _int_env("TRUST_PROXY_HOPS", 0, minimum=0)
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            parts = [part.strip() for part in forwarded.split(",") if part.strip()]
            if len(parts) >= hops:
                return parts[max(0, len(parts) - hops)]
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


def _hit(client_key: str, scope: str, limit: int, window_seconds: int, now: float) -> int | None:
    """Count one request against a bucket, returning the retry delay when over the limit."""
    key = (client_key, scope)
    window_index = int(now // window_seconds)
    entry = _buckets.get(key)
    if entry is None or entry[0] != window_seconds or entry[1] != window_index:
        max_tracked = _int_env("RATE_LIMIT_MAX_TRACKED", 10000, minimum=1)
        if entry is None:
            # An unbounded per-address map would let a flood of source addresses
            # exhaust memory through the limiter's own bookkeeping. At the cap the
            # least recently used buckets go, so a new client is never refused
            # entry; the only cost is that an evicted client's window restarts,
            # which happens solely under address-space pressure no single client
            # can create.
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


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Bound request volume per client address, with a tighter bound on ``POST /login``.

    ``POST /login`` is the only route that verifies a password, so it carries its
    own, tighter counter; both bounds are checked for a login request, the global
    one first. Values are read per request so they can be tuned without a restart.

    Cross-origin preflights never reach this middleware, because ``CORSMiddleware``
    is added outside it and answers them itself.
    """

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        now = time.monotonic()
        window_seconds = _int_env("RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1)
        client_key = _client_key(request)
        retry_after = _hit(
            client_key,
            _GLOBAL_SCOPE,
            _int_env("RATE_LIMIT_MAX", 1000, minimum=1),
            window_seconds,
            now,
        )
        if retry_after is None and request.method == "POST" and request.url.path == _LOGIN_PATH:
            retry_after = _hit(
                client_key,
                _AUTH_SCOPE,
                _int_env("AUTH_RATE_LIMIT_MAX", 10, minimum=1),
                window_seconds,
                now,
            )
        _count_request()
        if retry_after is not None:
            # The header middleware is outermost, so this refusal still leaves
            # carrying the full security-header set; nothing is added here.
            return JSONResponse(
                {"detail": "too many requests"},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)


# --- installation ----------------------------------------------------------

def install_security(app) -> None:
    """Mount the header set, the CORS policy and the limiter on a FastAPI app.

    Middleware is added in reverse execution order because Starlette composes it
    so the last one added is the outermost. The resulting request path is:
    security headers, then CORS (which answers preflight itself), then the
    limiter, then the router. The header middleware being outermost is what puts
    the set on a limiter's 429 as well as on a successful response, and CORS
    sitting outside the limiter is what keeps preflights off the client's budget.
    """
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins(),
        allow_methods=["GET", "POST"],
        allow_headers=["content-type"],
        allow_credentials=False,
        max_age=600,
    )
    app.add_middleware(SecurityHeadersMiddleware)


def reset_rate_limits() -> None:
    """Forget every counter and the sweep position.

    The counters are process state and the test process is shared between cases,
    so a suite calls this between cases to start each one from a clean budget.
    """
    global _requests_since_sweep
    _buckets.clear()
    _requests_since_sweep = 0
