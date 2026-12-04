"""Security controls of the Customer Orders API, asserted on real responses.

Every case observes the app as ``app.main`` built it: the header set, the CORS policy and the
limiter arrive through the single ``install_security(app)`` call made there, and ``_environment``
rebuilds that app under a changed configuration. One case mounts the same controls on a throwaway
probe instead, so the framework's own 500 path can be observed carrying the header set.
"""

import importlib
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

# Configuration is resolved when app.security mounts the controls, which app.main does at import
# time, so the environment is set before that import. What each name held beforehand is captured
# first: these are process-wide, and the child processes tests/test_tls.py spawns inherit them, so
# this module's configuration must not decide a sibling module's cases. teardown_module puts every
# one of them back.
_MODULE_ENVIRONMENT = {
    name: os.environ.get(name)
    for name in (
        "CORS_ALLOWED_ORIGINS",
        "RATE_LIMIT_WINDOW_SECONDS",
        "RATE_LIMIT_MAX",
        "AUTH_RATE_LIMIT_MAX",
        "TRUST_PROXY_HOPS",
        "TLS_ENABLED",
    )
}

os.environ["CORS_ALLOWED_ORIGINS"] = "http://allowed.example"
os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "60"
os.environ["RATE_LIMIT_MAX"] = "1000"
os.environ["AUTH_RATE_LIMIT_MAX"] = "3"
os.environ.pop("TRUST_PROXY_HOPS", None)
os.environ.pop("TLS_ENABLED", None)

# tests/test_routes.py is collected first and imports app.main, which captures the CORS allowlist
# while building its middleware; importing it a second time would silently reuse that app, built
# with no allowlist, and the allow-path cases below could not be observed. Dropping the module
# makes the import run app.main once more under the environment assigned above.
sys.modules.pop("app.main", None)

import pytest  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, products, orders, users  # noqa: E402
import app.security as security  # noqa: E402
from app.security import cors_options, install_security, reset_rate_limits  # noqa: E402

client = TestClient(app)

SECURITY_HEADERS = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-permitted-cross-domain-policies", "none"),
    ("cache-control", "no-store"),
)
CSP = "default-src 'none'; frame-ancestors 'none'"
# The four documentation responses FastAPI serves itself, the only responses exempt from the
# Content-Security-Policy: Swagger UI and ReDoc load inline styles and a CDN script, and the OAuth2
# redirect page is one inline script, which `default-src 'none'` would break. Every other path
# carries the policy.
CSP_EXEMPT_PATHS = ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect")
ALLOWED_ORIGIN = "http://allowed.example"
DENIED_ORIGIN = "http://denied.example"
HSTS = "max-age=31536000; includeSubDomains"

# Every request the boundary must refuse: the passwords sit outside the 8..128 bound, the names
# and identifiers outside their length bounds, the price and stock outside their floor and ceiling,
# and the infinite price is sent as a raw body because a JSON-serialising client will not encode it.
INVALID_PAYLOADS = (
    ("/users", {"json": {"email": "not-an-email", "password": "correct-horse"}}),
    ("/users", {"json": {"email": "short@example.com", "password": "1234567"}}),
    ("/users", {"json": {"email": "long@example.com", "password": "p" * 129}}),
    ("/products", {"json": {"name": "", "price": 1, "stock": 1}}),
    ("/products", {"json": {"name": "n" * 201, "price": 1, "stock": 1}}),
    ("/products", {"json": {"name": "x", "price": -1, "stock": 1}}),
    (
        "/products",
        {
            "content": '{"name": "x", "price": Infinity, "stock": 1}',
            "headers": {"content-type": "application/json"},
        },
    ),
    ("/products", {"json": {"name": "x", "price": 1, "stock": -1}}),
    ("/products", {"json": {"name": "x", "price": 1_000_000_001, "stock": 1}}),
    ("/products", {"json": {"name": "x", "price": 1, "stock": 1_000_000_001}}),
    ("/orders", {"json": {"product_id": "a" * 65, "quantity": 1}}),
    ("/orders", {"json": {"product_id": "missing", "quantity": 1_000_001}}),
)

# One refusal per body-accepting route, so the shared 422 envelope is pinned on each of them and
# not only on the routes that happen to have a validation case below.
ROUTE_REFUSALS = (
    ("/users", {"json": {"email": "not-an-email", "password": "correct-horse"}}),
    ("/login", {"json": {"email": "not-an-email", "password": "correct-horse"}}),
    ("/products", {"json": {"name": "", "price": 1, "stock": 1}}),
    ("/orders", {"json": {"product_id": "a" * 65, "quantity": 1}}),
)

LOGIN_BODY = {"email": "nobody@example.com", "password": "correct-horse"}


def setup_function():
    users.clear()
    products.clear()
    orders.clear()
    reset_rate_limits()


def teardown_module():
    """Put the process-wide environment back the way this module found it.

    The assignments at the top of the file exist only so app.main is imported under them. The test
    process is shared with the other modules and every child they spawn, so leaving them in place
    would let this module's allowlist and auth limit decide a sibling module's cases — in
    particular the transport cases tests/test_tls.py runs.
    """
    for name, value in _MODULE_ENVIRONMENT.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


def _assert_security_headers(response, expect_csp=True):
    for name, expected in SECURITY_HEADERS:
        assert response.headers.get(name) == expected, (name, response.headers.get(name))
    if expect_csp:
        assert response.headers.get("content-security-policy") == CSP
    else:
        assert "content-security-policy" not in response.headers


@contextmanager
def _environment(**changes):
    """Rebuild the app under changed environment values, then restore what was there.

    ``None`` means the variable must be absent. The controls resolve their configuration
    once, when ``install_security`` mounts them, so a changed value is observable only on
    an app built after the change: this drops ``app.main`` from ``sys.modules``, imports it
    again while the values are in place, and rebinds this module's client and stores to
    the rebuilt app. The counters are process state the next case must not inherit, so the
    limiter is reset on both sides, and the old module, client, stores and environment are
    put back afterwards.
    """
    global client, users, products, orders
    previous = {name: os.environ.get(name) for name in changes}
    previous_module = sys.modules["app.main"]
    previous_client = client
    previous_stores = (users, products, orders)
    for name, value in changes.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    reset_rate_limits()
    sys.modules.pop("app.main", None)
    try:
        rebuilt = importlib.import_module("app.main")
        client = TestClient(rebuilt.app)
        users, products, orders = rebuilt.users, rebuilt.products, rebuilt.orders
        yield
    finally:
        client = previous_client
        users, products, orders = previous_stores
        sys.modules["app.main"] = previous_module
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        reset_rate_limits()


# --- security headers ------------------------------------------------------


def test_health_carries_the_security_header_set():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    _assert_security_headers(response)


def test_validation_refusal_carries_the_security_header_set():
    response = client.post("/users", json={"email": "not-an-email", "password": "correct-horse"})
    assert response.status_code == 422
    _assert_security_headers(response)


def test_documentation_routes_are_exempt_from_the_content_security_policy():
    for path in CSP_EXEMPT_PATHS:
        response = client.get(path)
        assert response.status_code == 200, path
        _assert_security_headers(response, expect_csp=False)
    # The exemption is confined to the documentation responses: a representative set of the other
    # paths, a 404 included, still carries the exact policy, so an exemption that widened to every
    # path cannot pass this case.
    for path, status in (("/health", 200), ("/products", 200), (f"/orders/{uuid4()}", 404)):
        response = client.get(path)
        assert response.status_code == status, path
        assert response.headers.get("content-security-policy") == CSP, path


def test_hsts_is_absent_when_tls_is_not_declared():
    with _environment(TLS_ENABLED=None):
        response = client.get("/health")
        assert "strict-transport-security" not in response.headers


def test_hsts_is_present_when_tls_is_declared():
    with _environment(TLS_ENABLED="1"):
        response = client.get("/health")
        assert response.headers.get("strict-transport-security") == HSTS


def test_trust_proxy_hops_never_enables_hsts():
    with _environment(TLS_ENABLED=None, TRUST_PROXY_HOPS="1"):
        response = client.get("/health")
        assert "strict-transport-security" not in response.headers


@pytest.mark.parametrize("declaration", ["", "0", "false", "no", "off", "2"])
def test_hsts_stays_off_for_every_other_spelling(declaration):
    # Only an explicit truthy value declares TLS; reading anything else as "on" would
    # assert HSTS from a listener that answers plaintext, which is the harm the gate
    # exists to prevent.
    with _environment(TLS_ENABLED=declaration):
        assert "strict-transport-security" not in client.get("/health").headers


@pytest.mark.parametrize("declaration", ["1", "true"])
def test_hsts_is_asserted_for_an_explicit_truthy_spelling(declaration):
    with _environment(TLS_ENABLED=declaration):
        assert client.get("/health").headers.get("strict-transport-security") == HSTS


def test_an_unhandled_exception_still_carries_the_security_header_set():
    # Starlette builds ServerErrorMiddleware outside every user middleware, so a response the
    # framework wrote for an unhandled exception would leave without the set; the header
    # middleware answers that class itself, with the framework's own status and body.
    probe = FastAPI()
    install_security(probe)

    @probe.get("/boom")
    def boom():
        raise RuntimeError("boom")

    broken = TestClient(probe, raise_server_exceptions=False).get("/boom")
    assert broken.status_code == 500
    assert broken.text == "Internal Server Error"
    _assert_security_headers(broken)


# --- CORS ------------------------------------------------------------------


def test_cors_options_are_exported_with_the_configured_policy():
    # The options are a module-level name so the policy the service mounts can be imported
    # and asserted, not only observed on a response.
    assert cors_options() == {
        "allow_origins": [ALLOWED_ORIGIN],
        "allow_methods": ["GET", "POST"],
        "allow_headers": ["content-type"],
        "allow_credentials": False,
        "max_age": 600,
    }


def _cors_tokens(response, name):
    """A response header's value as a set of case-normalised tokens.

    Comparing tokens rather than substrings is what makes the assertions below exact: a substring
    test would read ``POST`` out of a value such as ``POSTX``, or ``origin`` out of
    ``X-Origin-Scheme``.
    """
    tokens = (token.strip() for token in response.headers.get(name, "").split(","))
    return {token.lower() for token in tokens if token}


def test_allowed_origin_is_echoed_with_vary():
    response = client.get("/health", headers={"origin": ALLOWED_ORIGIN})
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert "origin" in _cors_tokens(response, "vary")
    # Credentials are off because the service issues no cookie or session: a browser must never be
    # invited to attach one to a response it is allowed to read.
    assert "access-control-allow-credentials" not in response.headers


def test_denied_origins_receive_no_allow_origin_header():
    for origin in (DENIED_ORIGIN, "http://other.example"):
        response = client.get("/health", headers={"origin": origin})
        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers, origin


def test_a_wildcard_entry_is_dropped_instead_of_promoted():
    # Starlette reads "*" in allow_origins as allow-every-origin, so an entry that must match
    # nothing can never reach it: only the allow-listed origin stays, and any other origin is
    # refused exactly as it would be with no wildcard present at all.
    with _environment(CORS_ALLOWED_ORIGINS="*"):
        simple = client.get("/health", headers={"origin": DENIED_ORIGIN})
        assert simple.status_code == 200
        assert "access-control-allow-origin" not in simple.headers
        preflight = client.options(
            "/health",
            headers={"origin": DENIED_ORIGIN, "access-control-request-method": "GET"},
        )
        assert preflight.status_code == 400
        assert preflight.text == "Disallowed CORS origin"
        assert "access-control-allow-origin" not in preflight.headers
    with _environment(CORS_ALLOWED_ORIGINS=f"{ALLOWED_ORIGIN},*"):
        allowed = client.get("/health", headers={"origin": ALLOWED_ORIGIN})
        assert allowed.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN


def test_preflight_from_allowed_origin_is_accepted():
    response = client.options(
        "/health",
        headers={
            "origin": ALLOWED_ORIGIN,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert _cors_tokens(response, "access-control-allow-methods") == {"get", "post"}
    # The service configures content-type alone, and the response advertises the configured list
    # alone: Starlette's safelisted union is only the framework's internal request-header
    # admission check. So the tokens are checked here, and the exact value in the sibling case.
    assert "content-type" in _cors_tokens(response, "access-control-allow-headers")
    assert response.headers.get("access-control-max-age") == "600"
    # Credentials are off because the service issues no cookie or session.
    assert "access-control-allow-credentials" not in response.headers


def test_preflight_from_denied_origin_is_refused():
    response = client.options(
        "/health",
        headers={
            "origin": DENIED_ORIGIN,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
        },
    )
    assert response.status_code == 400
    assert response.text == "Disallowed CORS origin"
    assert "access-control-allow-origin" not in response.headers
    assert _cors_tokens(response, "access-control-allow-methods") == {"get", "post"}
    assert "content-type" in _cors_tokens(response, "access-control-allow-headers")
    assert response.headers.get("access-control-max-age") == "600"


def test_allowed_preflight_names_each_request_header_once():
    # The service configures content-type. Starlette unions that spelling with its own Title-Case
    # safelisted set for its request-header admission check, and the response advertises the
    # configured list alone, so the header is named exactly once — in the spelling the service
    # declares, not in Starlette's.
    response = client.options(
        "/health",
        headers={
            "origin": ALLOWED_ORIGIN,
            "access-control-request-method": "POST",
            "access-control-request-headers": "content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-headers") == "content-type"


# --- rate limiting ---------------------------------------------------------


def test_login_rate_limit_answers_429_with_the_shared_envelope():
    with _environment(AUTH_RATE_LIMIT_MAX="3"):
        responses = [client.post("/login", json=LOGIN_BODY) for _ in range(4)]
        for response in responses[:3]:
            assert response.status_code == 401
            assert response.json() == {"detail": "invalid credentials"}
        limited = responses[3]
        assert limited.status_code == 429
        assert limited.json() == {"detail": "too many requests"}
        assert int(limited.headers["retry-after"]) > 0
        _assert_security_headers(limited)
        assert client.get("/health").status_code == 200


def test_login_rate_limit_applies_without_configuration():
    # Configuration is resolved when the app is built, so with AUTH_RATE_LIMIT_MAX absent the
    # documented default of ten applies and the eleventh login in the window is the first refusal.
    # The counter belongs to a fixed window, so a wall-clock 60-second boundary crossed mid-case
    # would reset it and the eleventh request would not be refused; the hour-long window rules
    # that out.
    with _environment(AUTH_RATE_LIMIT_MAX=None, RATE_LIMIT_WINDOW_SECONDS="3600"):
        responses = [client.post("/login", json=LOGIN_BODY) for _ in range(11)]
    for response in responses[:10]:
        assert response.status_code == 401
    assert responses[10].status_code == 429
    assert responses[10].json() == {"detail": "too many requests"}
    assert int(responses[10].headers["retry-after"]) > 0


def test_a_tiny_tracked_cap_does_not_disable_the_login_bound():
    # The global and the login counters share one map, so a cap below two would let them
    # evict each other on every request and neither bound could ever trip. The floor falls
    # back to the documented cap instead, leaving the brute-force bound intact.
    with _environment(
        RATE_LIMIT_MAX_TRACKED="0", AUTH_RATE_LIMIT_MAX="3", RATE_LIMIT_WINDOW_SECONDS="3600"
    ):
        responses = [client.post("/login", json=LOGIN_BODY) for _ in range(4)]
    for response in responses[:3]:
        assert response.status_code == 401
    limited = responses[3]
    assert limited.status_code == 429
    assert limited.json() == {"detail": "too many requests"}
    assert int(limited.headers["retry-after"]) > 0


def test_a_below_floor_rate_limit_falls_back_to_the_documented_default():
    # Clamping to the floor would turn a one-character typo into a near deny-all limiter; the
    # documented default of a thousand requests per window applies instead.
    with _environment(RATE_LIMIT_MAX="-5", RATE_LIMIT_WINDOW_SECONDS="3600"):
        assert [client.get("/health").status_code for _ in range(5)] == [200] * 5


def test_a_short_forwarded_header_is_keyed_on_the_socket_peer():
    # Fewer entries than the declared hops means the header is not trusted at all: the three
    # requests share the peer's bucket, so the third exceeds a global limit of two.
    with _environment(TRUST_PROXY_HOPS="2", RATE_LIMIT_MAX="2", RATE_LIMIT_WINDOW_SECONDS="3600"):
        short = [
            client.get("/health", headers={"x-forwarded-for": f"10.0.0.{last_octet}"}).status_code
            for last_octet in (1, 2, 3)
        ]
    assert short == [200, 200, 429]
    # One declared hop against a one-entry header is enough to trust it, so each distinct
    # address is a separate client with its own budget.
    with _environment(TRUST_PROXY_HOPS="1", RATE_LIMIT_MAX="2", RATE_LIMIT_WINDOW_SECONDS="3600"):
        supplied = [
            client.get("/health", headers={"x-forwarded-for": f"10.0.0.{last_octet}"}).status_code
            for last_octet in (1, 2, 3)
        ]
    assert supplied == [200, 200, 200]


def test_repeated_forwarded_fields_are_joined_before_the_positional_pick():
    # A repeated header field is valid HTTP and the ASGI scope keeps each field separate, so a
    # proxy that appends its own x-forwarded-for field rather than extending the caller's leaves
    # the caller's field first in the scope. Reading only that first field would hand the counter's
    # key to whoever sent it, so every field is joined and the positional pick runs over the whole
    # list a proxy chain produces: the rightmost field keys the bucket, which is why varying the
    # leading field must not change the key and the second request is the refusal.
    with _environment(TRUST_PROXY_HOPS="1", RATE_LIMIT_MAX="1", RATE_LIMIT_WINDOW_SECONDS="3600"):
        supplied = (
            ("10.7.7.1", "10.7.7.2"),
            ("10.7.7.9", "10.7.7.2"),
        )
        statuses = [
            client.get(
                "/health",
                headers=[("x-forwarded-for", first), ("x-forwarded-for", second)],
            ).status_code
            for first, second in supplied
        ]
    assert statuses == [200, 429], statuses


def test_a_proxy_hop_count_above_the_ceiling_falls_back_to_the_socket_peer():
    # A declared count larger than the real chain would put the positional pick on an entry the
    # caller supplied, so the setting is capped at the ten hops the Node service also accepts and a
    # value above the cap falls back to the documented default of 0. The three distinct forwarding
    # headers are then one socket peer, so the third request exceeds a global limit of two.
    with _environment(TRUST_PROXY_HOPS="11", RATE_LIMIT_MAX="2", RATE_LIMIT_WINDOW_SECONDS="3600"):
        supplied = [
            client.get("/health", headers={"x-forwarded-for": f"10.9.9.{last_octet}"}).status_code
            for last_octet in (1, 2, 3)
        ]
        assert supplied == [200, 200, 429], supplied
        # A header padded to the declared hop count is where the ceiling shows: an unbounded
        # TRUST_PROXY_HOPS of 11 would read the leftmost, caller-written entry as the key and admit
        # all three, while the fallback to 0 ignores the header altogether.
        reset_rate_limits()
        padded = [
            client.get(
                "/health",
                headers={
                    "x-forwarded-for": f"10.8.8.{last_octet},"
                    + ",".join(f"10.9.9.{index}" for index in range(1, 11))
                },
            ).status_code
            for last_octet in (1, 2, 3)
        ]
        assert padded == [200, 200, 429], padded


def test_global_rate_limit_answers_429_with_the_shared_envelope():
    # RATE_LIMIT_MAX bounds every route, so the limit-plus-one request is driven against a route
    # that checks no credential. The hour-long window keeps a wall-clock boundary from resetting
    # the count mid-case.
    with _environment(RATE_LIMIT_MAX="3", RATE_LIMIT_WINDOW_SECONDS="3600"):
        responses = [client.get("/health") for _ in range(4)]
        for response in responses[:3]:
            assert response.status_code == 200
            assert response.json() == {"status": "ok"}
        limited = responses[3]
        assert limited.status_code == 429
        assert limited.json() == {"detail": "too many requests"}
        assert int(limited.headers["retry-after"]) > 0
        _assert_security_headers(limited)


def test_rate_limit_budget_is_per_client_address():
    # The budget belongs to the client address, which with one declared proxy hop is the
    # X-Forwarded-For entry that proxy observed: one source spending its budget cannot refuse
    # another, and each address is bounded on its own.
    with _environment(
        RATE_LIMIT_MAX="1", RATE_LIMIT_WINDOW_SECONDS="3600", TRUST_PROXY_HOPS="1"
    ):
        first = client.get("/health", headers={"x-forwarded-for": "203.0.113.10"})
        repeat = client.get("/health", headers={"x-forwarded-for": "203.0.113.10"})
        other = client.get("/health", headers={"x-forwarded-for": "203.0.113.11"})
        assert first.status_code == 200
        assert repeat.status_code == 429
        assert repeat.json() == {"detail": "too many requests"}
        assert other.status_code == 200


def test_preflight_does_not_consume_the_client_budget():
    # CORSMiddleware is mounted outside the limiter, so it answers a preflight itself and the
    # limiter never runs for one. The budget here is a single request: two preflights followed by
    # a served GET can only happen if they were charged nothing, and the GET after it being
    # refused is what shows the budget really was one rather than the case being vacuous.
    preflight = {
        "origin": ALLOWED_ORIGIN,
        "access-control-request-method": "POST",
        "access-control-request-headers": "content-type",
    }
    with _environment(RATE_LIMIT_MAX="1", RATE_LIMIT_WINDOW_SECONDS="3600"):
        for _ in range(2):
            response = client.options("/health", headers=preflight)
            assert response.status_code == 200
            assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
        served = client.get("/health")
        refused = client.get("/health")
        assert served.status_code == 200
        assert refused.status_code == 429


# --- the address the counter is keyed on ------------------------------------


def _scope(headers=(), peer="10.0.0.1"):
    """Build the ASGI scope the resolver reads, with its peer and headers under the case's control."""
    return {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/health",
        "raw_path": b"/health",
        "query_string": b"",
        "root_path": "",
        "headers": [(name.encode(), value.encode()) for name, value in headers],
        "client": (peer, 1234),
        "server": ("testserver", 80),
    }


@pytest.mark.parametrize(
    "hops, forwarded, expected",
    (
        # The header is caller-supplied, so with no proxy declared the socket peer keys the counter
        # even when the header is present: trusting it unconditionally would let one client mint
        # unlimited counters, which is the bypass this resolution exists to prevent.
        (0, "1.1.1.1", "10.0.0.1"),
        # One declared hop names the rightmost entry, two the entry before it; the three-entry
        # header is what separates the second hop from the leftmost entry.
        (1, "1.1.1.1, 2.2.2.2", "2.2.2.2"),
        (2, "1.1.1.1, 2.2.2.2", "1.1.1.1"),
        (2, "1.1.1.1, 2.2.2.2, 3.3.3.3", "2.2.2.2"),
        # Hops declared but no header sent: there is nothing to read, so the peer stands.
        (1, None, "10.0.0.1"),
        # Fewer entries than the declared hops is an under-supplied header, which is as
        # caller-controlled as an over-supplied one, so the peer stands here too.
        (3, "1.1.1.1, 2.2.2.2", "10.0.0.1"),
    ),
)
def test_client_key_resolves_the_address_the_proxy_declaration_names(hops, forwarded, expected):
    headers = () if forwarded is None else (("x-forwarded-for", forwarded),)
    assert security._client_key(_scope(headers), hops) == expected


def test_a_substituted_client_address_is_one_shared_bucket_and_warns_once(capsys):
    # A server that rewrites the ASGI client address from X-Forwarded-For — uvicorn's proxy-header
    # handling, which the explicit launch form leaves on — loses the peer port in doing so, while an
    # established connection always carries one. At the documented default of no declared hops an
    # address with no port and a forwarding field beside it was never observed on the wire, so two
    # different supplied values are one key rather than two buckets the caller minted.
    keys = []
    for supplied in ("203.0.113.1", "203.0.113.2"):
        scope = _scope((("x-forwarded-for", supplied),))
        scope["client"] = (supplied, 0)
        keys.append(security._client_key(scope, 0))
    assert keys[0] == keys[1]
    assert keys[0] != "203.0.113.1"
    # One warning names the three ways to restore per-client keying, and only the first substituted
    # request prints it: an operator gets one line, not one per request.
    warning = capsys.readouterr().err
    assert "python -m app" in warning and "--no-proxy-headers" in warning
    assert "FORWARDED_ALLOW_IPS" in warning
    again = _scope((("x-forwarded-for", "203.0.113.5"),))
    again["client"] = ("203.0.113.5", 0)
    assert security._client_key(again, 0) == keys[0]
    assert capsys.readouterr().err == ""
    # Nothing else moves. A real peer port is the transport's own address, so it stays the key even
    # beside a forwarding header, and a declared hop keeps its positional pick.
    transmitted = _scope((("x-forwarded-for", "203.0.113.3"),))
    assert security._client_key(transmitted, 0) == "10.0.0.1"
    declared = _scope((("x-forwarded-for", "203.0.113.4"),))
    declared["client"] = ("203.0.113.4", 0)
    assert security._client_key(declared, 1) == "203.0.113.4"


# --- limiter configuration and store guards ---------------------------------


@pytest.mark.parametrize("raw", (None, "", "abc", "  "))
def test_int_env_falls_back_to_the_documented_default(raw):
    # A blank or unparsable value behaves exactly as if the variable were unset, so a mistyped
    # setting cannot take the window or a bound out of the service.
    with _environment(RATE_LIMIT_WINDOW_SECONDS=raw):
        assert security._int_env("RATE_LIMIT_WINDOW_SECONDS", 60, minimum=1) == 60


def test_int_env_treats_a_value_below_its_floor_as_unset():
    # The floor exists so a mistyped value cannot silently become a different control; below it the
    # documented default applies rather than the floor. The same rule is asserted through the app
    # by test_a_below_floor_rate_limit_falls_back_to_the_documented_default.
    with _environment(RATE_LIMIT_MAX="0"):
        assert security._int_env("RATE_LIMIT_MAX", 1000, minimum=1) == 1000


@pytest.mark.parametrize("raw", ("+5", "1_000", "\u0661\u0662", "0x10", "2w"))
def test_int_env_accepts_a_run_of_ascii_decimal_digits_only(raw):
    # int() takes a leading "+", digit-group underscores and a decimal digit of any script, and the
    # Node reader for the same variables takes none of them, so a shared value would mean one thing
    # here and the documented default there: TRUST_PROXY_HOPS="+1" would hand this limiter a
    # caller-supplied forwarding entry while the other service stayed on the socket peer. The pair
    # of Arabic-Indic digits is twelve in a non-ASCII script, the spelling only a Unicode-aware
    # digit class would admit. The default is one no spelling here parses to, so the lenient reader
    # this closes cannot satisfy a case by coincidence.
    with _environment(AUTH_RATE_LIMIT_MAX=raw):
        assert security._int_env("AUTH_RATE_LIMIT_MAX", 10, minimum=0) == 10


@pytest.mark.parametrize("raw, expected", ((str(2**53 - 1), 2**53 - 1), (str(2**53), 1000)))
def test_int_env_bounds_a_count_at_the_largest_integer_both_readers_accept(raw, expected):
    # The Node reader falls back above Number.MAX_SAFE_INTEGER rather than configure a count it
    # cannot represent exactly, so the same ceiling applies here: a value above it falls back to
    # the documented default instead of configuring a limiter nobody intended.
    with _environment(RATE_LIMIT_MAX=raw):
        assert security._int_env("RATE_LIMIT_MAX", 1000, minimum=0) == expected


@pytest.mark.parametrize(
    "name, default, minimum, maximum",
    (
        # One row per setting install_security reads, so no reader keeps a conversion an over-long run
        # can break: the value and the range are the ones that call site passes.
        ("RATE_LIMIT_WINDOW_SECONDS", 60, 1, security._MAX_RATE_LIMIT_WINDOW_SECONDS),
        ("RATE_LIMIT_MAX", 1000, 0, security._MAX_SAFE_INTEGER),
        ("AUTH_RATE_LIMIT_MAX", 10, 0, security._MAX_SAFE_INTEGER),
        ("RATE_LIMIT_MAX_TRACKED", 10000, 2, security._MAX_SAFE_INTEGER),
        ("TRUST_PROXY_HOPS", 0, 0, 10),
    ),
)
def test_int_env_falls_back_for_a_run_past_the_conversion_limit(name, default, minimum, maximum):
    # CPython refuses to convert a decimal string longer than 4300 digits, and install_security reads
    # every one of these settings while app.main is being imported, so the ValueError used to stop the
    # service from starting instead of falling back as the runbook promises. A count that large cannot
    # be inside the range either service honours, and the Node reader converts it and falls back, so
    # the documented default is the outcome asserted here — with nothing escaping.
    with _environment(**{name: "9" * 4301}):
        assert security._int_env(name, default, minimum=minimum, maximum=maximum) == default


def test_int_env_honours_a_run_padded_with_leading_zeros():
    # Leading zeros carry no magnitude, so a zero-padded run is the number its significant digits
    # spell: the Node reader converts 4300 zeros followed by "2" to 2 and accepts it. Bounding the
    # total length instead would make that one shared value mean 2 on the Node service and the
    # default here, so the padding is counted out and only the significant digits are bounded.
    with _environment(RATE_LIMIT_MAX="0" * 4300 + "2"):
        assert security._int_env("RATE_LIMIT_MAX", 1000, minimum=0) == 2


def test_an_overlong_setting_does_not_stop_the_service_starting():
    # The startup contract the crash broke, observed where an operator meets it: install_security
    # runs at import time, so one over-long value has to fall back rather than take the process down.
    # A fresh interpreter is what shows the import path rather than this process's already-built app.
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=Path(__file__).resolve().parents[1],
        env=dict(os.environ, AUTH_RATE_LIMIT_MAX="9" * 4301),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


def test_a_window_above_the_node_ceiling_falls_back_to_the_documented_default():
    # The Node reader refuses a window above 2**31-1 ms, so 2147484 s — one second past the largest
    # whole second inside it — cannot mean a different thing here: it falls back to the 60-second
    # default. A window that never rolled over would report a delay in the order of the value
    # itself, so the refusal's Retry-After being at most a minute is what shows the default window.
    with _environment(RATE_LIMIT_MAX="1", RATE_LIMIT_WINDOW_SECONDS="2147484"):
        admitted = client.get("/health")
        refused = client.get("/health")
        assert admitted.status_code == 200
        assert refused.status_code == 429
        assert int(refused.headers["retry-after"]) <= 60


def test_a_window_at_the_node_ceiling_is_honoured():
    # 2147483 s is inside the Node ceiling — its millisecond value is 2147483000 — so it is
    # accepted rather than capped. The refusal's delay is then in the order of the window itself,
    # far above a minute, which is what makes the ceiling a boundary between the two services
    # rather than a blanket cap on long windows.
    with _environment(RATE_LIMIT_MAX="1", RATE_LIMIT_WINDOW_SECONDS="2147483"):
        admitted = client.get("/health")
        refused = client.get("/health")
        assert admitted.status_code == 200
        assert refused.status_code == 429
        assert int(refused.headers["retry-after"]) > 60


def test_allowed_origins_drops_blank_entries():
    # Spaces around the separators are an operator's spacing and an empty entry is not an origin;
    # left in the list it would match nothing while appearing to permit something.
    with _environment(CORS_ALLOWED_ORIGINS=" http://a.example , ,http://b.example "):
        assert security._allowed_origins() == ["http://a.example", "http://b.example"]


def test_tracked_key_cap_evicts_the_oldest_bucket_rather_than_refusing_a_new_client():
    # The per-address map grows by one bucket for every source address seen, so it is capped, and
    # at the cap the least recently used bucket goes. Two things follow, both observed here: a new
    # client is served instead of being refused entry, and the evicted client's window restarts,
    # which is why the first client is served again once it returns. The cap's floor is two, so
    # two is the smallest cap that can evict anything.
    first_client = {"x-forwarded-for": "198.51.100.1"}
    second_client = {"x-forwarded-for": "198.51.100.2"}
    third_client = {"x-forwarded-for": "198.51.100.3"}
    with _environment(
        RATE_LIMIT_MAX="1",
        RATE_LIMIT_MAX_TRACKED="2",
        RATE_LIMIT_WINDOW_SECONDS="3600",
        TRUST_PROXY_HOPS="1",
    ):
        assert client.get("/health", headers=first_client).status_code == 200
        assert client.get("/health", headers=first_client).status_code == 429
        assert client.get("/health", headers=second_client).status_code == 200
        assert client.get("/health", headers=third_client).status_code == 200
        assert client.get("/health", headers=first_client).status_code == 200


def test_sweep_runs_once_per_the_documented_interval(monkeypatch):
    # The sweep is what stops the map from keeping expired buckets for the life of the process, and
    # it runs on the documented request interval. It is observed through a recorder on the sweep
    # itself, so no counter state is read.
    sweeps = []
    monkeypatch.setattr(security, "_sweep", sweeps.append)
    with _environment():
        for _ in range(security._SWEEP_INTERVAL - 1):
            security._count_request()
        assert sweeps == []
        security._count_request()
        assert len(sweeps) == 1
        # The sweep re-arms the counter, so a second full interval passes before it runs again.
        for _ in range(security._SWEEP_INTERVAL - 1):
            security._count_request()
        assert len(sweeps) == 1


def test_an_elapsed_window_readmits_the_client():
    # A bucket belongs to one window index, so a client refused in one window is admitted again in
    # the next. The times are passed in rather than read from the clock, so nothing here waits for
    # a window to elapse in real time.
    with _environment():
        assert security._hit("198.51.100.7", "global", 1, 60, 0.0, 10_000) is None
        refusal = security._hit("198.51.100.7", "global", 1, 60, 0.0, 10_000)
        assert refusal is not None
        assert refusal > 0
        security._sweep(60.0)
        assert security._hit("198.51.100.7", "global", 1, 60, 60.0, 10_000) is None


# --- input validation ------------------------------------------------------


def test_every_invalid_payload_is_refused_with_422():
    for path, kwargs in INVALID_PAYLOADS:
        response = client.post(path, **kwargs)
        assert response.status_code == 422, (path, kwargs, response.text)


def test_every_route_answers_with_exactly_loc_msg_and_type():
    # Pydantic also renders `input`, `ctx` and `url`, so the handler that drops them is asserted on
    # every body-accepting route: an exact key set is what catches one of them coming back, or
    # `msg` being dropped.
    for path, kwargs in ROUTE_REFUSALS:
        response = client.post(path, **kwargs)
        assert response.status_code == 422, (path, response.text)
        entries = response.json()["detail"]
        assert entries, path
        for entry in entries:
            assert set(entry) == {"loc", "msg", "type"}, (path, entry)
            assert isinstance(entry["msg"], str) and entry["msg"], (path, entry)


def _submitted_strings(kwargs):
    """The string values the request submitted, read from the JSON body when it has one."""
    payload = kwargs.get("json")
    if not isinstance(payload, dict):
        return ()
    return tuple(value for value in payload.values() if isinstance(value, str))


def test_validation_refusals_do_not_echo_the_submitted_values():
    for path, kwargs in INVALID_PAYLOADS:
        response = client.post(path, **kwargs)
        assert response.status_code == 422, (path, kwargs, response.text)
        for entry in response.json()["detail"]:
            assert isinstance(entry, dict), (path, entry)
            assert "input" not in entry, (path, entry)
            assert "ctx" not in entry, (path, entry)
        # The absent members are only half the property: a handler that folded the submitted value
        # into `msg`, or into the response text some other way, would leave them absent and still
        # reflect the input. Values shorter than four characters are left out because a value that
        # short matches the response text coincidentally rather than by reflection — the empty
        # product name matches every response outright — so the scan's floor is four characters.
        for value in _submitted_strings(kwargs):
            if len(value) >= 4:
                assert value not in response.text, (path, value, response.text)


def test_short_password_refusal_does_not_reflect_the_submitted_password():
    response = client.post("/users", json={"email": "short@example.com", "password": "1234567"})
    assert response.status_code == 422
    assert "1234567" not in response.text


def test_login_refusals_do_not_echo_the_submitted_values():
    # /login shares RegisterRequest with /users, so its two refusals carry the same non-reflection
    # property: a malformed e-mail and an out-of-bound password neither of which may come back.
    invalid_email = client.post(
        "/login", json={"email": "not-an-email", "password": "correct-horse"}
    )
    assert invalid_email.status_code == 422
    assert "not-an-email" not in invalid_email.text
    assert "correct-horse" not in invalid_email.text
    long_password = client.post("/login", json=dict(LOGIN_BODY, password="p" * 129))
    assert long_password.status_code == 422
    assert "p" * 129 not in long_password.text


# --- frozen route contracts ------------------------------------------------


def test_zero_quantity_order_keeps_its_400_quantity_refusal():
    product = client.post("/products", json={"name": "Keyboard", "price": 25, "stock": 8})
    assert product.status_code == 201
    response = client.post("/orders", json={"product_id": product.json()["id"], "quantity": 0})
    assert response.status_code == 400
    assert response.json() == {"detail": "quantity must be positive"}


def test_unknown_product_is_refused_before_the_quantity_check():
    response = client.post("/orders", json={"product_id": "missing", "quantity": 0})
    assert response.status_code == 404
    assert response.json() == {"detail": "product not found"}


def test_order_without_a_product_id_is_refused_as_malformed():
    # `product_id` is a required field, so a body without one fails validation with 422 and a `loc`
    # naming the field. An identifier that is present but unknown answers 404 `product not found`
    # instead, which is what test_unknown_product_is_refused_before_the_quantity_check pins and
    # what test_product_id_length_boundary_is_admitted reaches with a 64-character identifier at
    # the top of the field's bound. The two refusals are distinct — a missing field is malformed
    # input, an unknown id is a lookup that found nothing — so neither may be conflated with the
    # other.
    response = client.post("/orders", json={"quantity": 0})
    assert response.status_code == 422
    assert any("product_id" in entry["loc"] for entry in response.json()["detail"])


def test_unknown_order_returns_404():
    response = client.get(f"/orders/{uuid4()}")
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}


def test_order_path_parameter_is_not_constrained_to_uuids():
    response = client.get("/orders/not-a-uuid")
    assert response.status_code == 404
    assert response.json() == {"detail": "order not found"}


# --- boundary-valid values -------------------------------------------------


def test_password_length_boundaries_are_admitted():
    shortest = client.post(
        "/users", json={"email": "shortest@example.com", "password": "12345678"}
    )
    assert shortest.status_code == 201
    longest = client.post(
        "/users", json={"email": "longest@example.com", "password": "p" * 128}
    )
    assert longest.status_code == 201


def test_product_name_length_boundary_is_admitted():
    response = client.post("/products", json={"name": "n" * 200, "price": 1, "stock": 1})
    assert response.status_code == 201


def test_zero_price_and_zero_stock_are_admitted():
    response = client.post("/products", json={"name": "Free sample", "price": 0, "stock": 0})
    assert response.status_code == 201


def test_price_and_stock_at_their_ceiling_are_admitted():
    # The upper bound refuses 1_000_000_001 in INVALID_PAYLOADS; the value at the bound itself must
    # still be accepted, so the ceiling is shown to refuse only what is above it.
    response = client.post(
        "/products",
        json={"name": "Ceiling", "price": 1_000_000_000, "stock": 1_000_000_000},
    )
    assert response.status_code == 201
    assert response.json()["price"] == 1_000_000_000
    assert response.json()["stock"] == 1_000_000_000


def test_zero_priced_order_totals_zero():
    product = client.post("/products", json={"name": "Free sample", "price": 0, "stock": 1})
    assert product.status_code == 201
    response = client.post("/orders", json={"product_id": product.json()["id"], "quantity": 1})
    assert response.status_code == 201
    assert response.json()["total"] == 0


def test_product_id_length_boundary_is_admitted():
    response = client.post("/orders", json={"product_id": "a" * 64, "quantity": 1})
    assert response.status_code == 404
    assert response.json() == {"detail": "product not found"}


# --- the two deliberate validation refusals --------------------------------


def test_short_registration_password_is_deliberately_refused():
    # The 8..128 bound on a password is deliberate, so a password this short is refused 422
    # `string_too_short` and no user is stored: the floor is a contract decision, not an accident
    # of the boundary.
    response = client.post("/users", json={"email": "short@example.com", "password": "1234567"})
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "string_too_short"
    assert users == {}


def test_malformed_login_body_is_deliberately_refused_before_the_credential_check():
    # `POST /login` validates the body before the credential comparison, so a malformed body is
    # refused 422 at the offending field rather than reaching the credential check — do not reorder
    # these steps.
    response = client.post("/login", json={"email": "not-an-email", "password": "correct-horse"})
    assert response.status_code == 422
    entries = response.json()["detail"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["loc"] == ["body", "email"]
    assert entry["type"] == "value_error"
    assert isinstance(entry["msg"], str) and entry["msg"]
    assert "input" not in entry and "ctx" not in entry
    assert "correct-horse" not in response.text


def test_login_password_outside_the_length_bound_is_deliberately_refused():
    # A password outside the 8..128 bound is refused 422 at `body.password` by the same validation
    # that runs before the credential comparison, while a well-formed login whose password is
    # simply wrong still reaches that comparison and answers 401 `invalid credentials`.
    refusals = (
        ("1234567", "string_too_short"),
        ("p" * 129, "string_too_long"),
    )
    for password, expected_type in refusals:
        response = client.post("/login", json=dict(LOGIN_BODY, password=password))
        assert response.status_code == 422, password
        entries = response.json()["detail"]
        assert len(entries) == 1, (password, entries)
        assert entries[0]["loc"] == ["body", "password"], password
        assert entries[0]["type"] == expected_type, (password, entries[0])


def test_unregistered_login_still_answers_401():
    response = client.post("/login", json=LOGIN_BODY)
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid credentials"}
