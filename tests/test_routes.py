import os

from fastapi.testclient import TestClient

# Configuration is resolved when app.security mounts the controls, which app.main does at import
# time, so the environment is set before that import. What each name held beforehand is captured
# first and put back the moment the import returns: these are process-wide, a spawned child
# inherits them, and a sibling module assigns its own while the suite is collected, so anything
# this module left in place would decide a sibling's cases.
_MODULE_ENVIRONMENT = {
    name: os.environ.get(name)
    for name in (
        "CORS_ALLOWED_ORIGINS",
        "RATE_LIMIT_WINDOW_SECONDS",
        "RATE_LIMIT_MAX",
        "AUTH_RATE_LIMIT_MAX",
        "RATE_LIMIT_MAX_TRACKED",
        "TRUST_PROXY_HOPS",
        "TLS_ENABLED",
    )
}

def _restore_environment():
    """Put every security setting back the way this module found it."""
    for name, value in _MODULE_ENVIRONMENT.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value

# The four cases below make a handful of requests, so both bounds are set far above that count and
# the window far beyond the run: whatever the shell exports, this app is never throttled, and the
# refusals the cases assert are the routes' own. The names that only decide a response header, a
# client key or the tracked-bucket cap are unset, so the app is built with the documented defaults
# instead of the ambient values.
os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "3600"
os.environ["RATE_LIMIT_MAX"] = "100000"
os.environ["AUTH_RATE_LIMIT_MAX"] = "100000"
os.environ.pop("CORS_ALLOWED_ORIGINS", None)
os.environ.pop("RATE_LIMIT_MAX_TRACKED", None)
os.environ.pop("TRUST_PROXY_HOPS", None)
os.environ.pop("TLS_ENABLED", None)

from app.main import app, products, orders, users  # noqa: E402

# The app captured every one of these settings while it was built, so the process-wide values go
# back now rather than after the cases. A sibling module assigns its own over the same names while
# the suite is collected, and a restore that ran later would overwrite those with this snapshot.
_restore_environment()

client = TestClient(app)

def setup_function():
    users.clear()
    products.clear()
    orders.clear()

def test_health_probe():
    assert client.get("/health").json() == {"status": "ok"}

def test_register_route_creates_user():
    response = client.post("/users", json={"email": "a@example.com", "password": "pw123456"})
    assert response.status_code == 201
    assert response.json()["email"] == "a@example.com"

def test_product_route_creates_product():
    response = client.post("/products", json={"name": "Keyboard", "price": 25, "stock": 8})
    assert response.status_code == 201
    assert response.json()["name"] == "Keyboard"

def test_order_rejects_unknown_product():
    response = client.post("/orders", json={"product_id": "missing", "quantity": 1})
    assert response.status_code == 404
