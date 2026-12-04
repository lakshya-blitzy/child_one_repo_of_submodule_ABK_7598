"""Security controls of the Customer Orders API, asserted on real responses.

Every case observes the app as ``app.main`` built it: the header set, the CORS policy and the
limiter arrive through the single ``install_security(app)`` call made there, and nothing here
constructs, registers or re-mounts a middleware.
"""

import os
import sys
from contextlib import contextmanager
from uuid import uuid4

# Configuration is read when app.security builds the middleware, which app.main does at import
# time, so the environment is set before that import.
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

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, products, orders, users  # noqa: E402
from app.security import reset_rate_limits  # noqa: E402

client = TestClient(app)

SECURITY_HEADERS = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-permitted-cross-domain-policies", "none"),
)
CSP = "default-src 'none'; frame-ancestors 'none'"
CORS_EXEMPT_PATHS = ("/docs", "/redoc", "/openapi.json")
ALLOWED_ORIGIN = "http://allowed.example"
DENIED_ORIGIN = "http://denied.example"
HSTS = "max-age=31536000; includeSubDomains"

# Every request the boundary must refuse: the passwords sit outside the 8..128 bound, the names
# and identifiers outside their length bounds, the price and stock below their floor, and the
# infinite price is sent as a raw body because a JSON-serialising client will not encode it.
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
    ("/orders", {"json": {"product_id": "a" * 65, "quantity": 1}}),
    ("/orders", {"json": {"product_id": "missing", "quantity": 1_000_001}}),
)

LOGIN_BODY = {"email": "nobody@example.com", "password": "correct-horse"}


def setup_function():
    users.clear()
    products.clear()
    orders.clear()
    reset_rate_limits()


def _assert_security_headers(response, expect_csp=True):
    for name, expected in SECURITY_HEADERS:
        assert response.headers.get(name) == expected, (name, response.headers.get(name))
    if expect_csp:
        assert response.headers.get("content-security-policy") == CSP
    else:
        assert "content-security-policy" not in response.headers


@contextmanager
def _environment(**changes):
    """Apply environment changes for one case, then restore what was there before.

    ``None`` means the variable must be absent. The limiter is reset on both sides because every
    configuration these cases change is read per request, and the counters are process state the
    next case must not inherit.
    """
    previous = {name: os.environ.get(name) for name in changes}
    for name, value in changes.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    reset_rate_limits()
    try:
        yield
    finally:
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
    for path in CORS_EXEMPT_PATHS:
        response = client.get(path)
        assert response.status_code == 200, path
        _assert_security_headers(response, expect_csp=False)
    assert client.get("/health").headers.get("content-security-policy") == CSP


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


# --- CORS ------------------------------------------------------------------


def test_allowed_origin_is_echoed_with_vary():
    response = client.get("/health", headers={"origin": ALLOWED_ORIGIN})
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert "origin" in response.headers.get("vary", "").lower()


def test_denied_origins_receive_no_allow_origin_header():
    for origin in (DENIED_ORIGIN, "http://other.example"):
        response = client.get("/health", headers={"origin": origin})
        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers, origin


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
    assert "POST" in response.headers.get("access-control-allow-methods", "")
    assert "content-type" in response.headers.get("access-control-allow-headers", "").lower()
    assert response.headers.get("access-control-max-age") == "600"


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
    assert "POST" in response.headers.get("access-control-allow-methods", "")
    assert "content-type" in response.headers.get("access-control-allow-headers", "").lower()
    assert response.headers.get("access-control-max-age") == "600"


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
    # The limit is read per request, so with AUTH_RATE_LIMIT_MAX absent the documented default of
    # ten applies and the eleventh login in the window is the first refusal.
    with _environment(AUTH_RATE_LIMIT_MAX=None):
        responses = [client.post("/login", json=LOGIN_BODY) for _ in range(11)]
    for response in responses[:10]:
        assert response.status_code == 401
    assert responses[10].status_code == 429
    assert responses[10].json() == {"detail": "too many requests"}
    assert int(responses[10].headers["retry-after"]) > 0


# --- input validation ------------------------------------------------------


def test_every_invalid_payload_is_refused_with_422():
    for path, kwargs in INVALID_PAYLOADS:
        response = client.post(path, **kwargs)
        assert response.status_code == 422, (path, kwargs, response.text)


def test_validation_refusals_do_not_echo_the_submitted_values():
    for path, kwargs in INVALID_PAYLOADS:
        response = client.post(path, **kwargs)
        assert response.status_code == 422, (path, kwargs, response.text)
        for entry in response.json()["detail"]:
            assert isinstance(entry, dict), (path, entry)
            assert "input" not in entry, (path, entry)
            assert "ctx" not in entry, (path, entry)


def test_short_password_refusal_does_not_reflect_the_submitted_password():
    response = client.post("/users", json={"email": "short@example.com", "password": "1234567"})
    assert response.status_code == 422
    assert "1234567" not in response.text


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


# --- the two deliberate refusals of the change ------------------------------


def test_short_registration_password_is_deliberately_refused():
    # A password this short registered successfully before the 8-character minimum was applied,
    # so the 422 is the change's own decision rather than an accident of the boundary.
    response = client.post("/users", json={"email": "short@example.com", "password": "1234567"})
    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "string_too_short"
    assert users == {}


def test_malformed_login_body_is_deliberately_refused_before_the_credential_check():
    # The same request answered 401 before the body was validated; validation now runs first, so
    # junk input is refused as malformed instead of as a credential failure.
    response = client.post("/login", json={"email": "not-an-email", "password": "correct-horse"})
    assert response.status_code == 422
    assert isinstance(response.json()["detail"], list)


def test_unregistered_login_still_answers_401():
    response = client.post("/login", json=LOGIN_BODY)
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid credentials"}
