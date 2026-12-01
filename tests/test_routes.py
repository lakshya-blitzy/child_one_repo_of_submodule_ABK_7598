from fastapi.testclient import TestClient
from app.main import app, products, orders, users

client = TestClient(app)

def setup_function():
    users.clear()
    products.clear()
    orders.clear()

def test_health_probe():
    assert client.get("/health").json() == {"status": "ok"}

def test_register_route_creates_user():
    response = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert response.status_code == 201
    assert response.json()["email"] == "a@example.com"

def test_product_route_creates_product():
    response = client.post("/products", json={"name": "Keyboard", "price": 25, "stock": 8})
    assert response.status_code == 201
    assert response.json()["name"] == "Keyboard"

def test_order_rejects_unknown_product():
    response = client.post("/orders", json={"product_id": "missing", "quantity": 1})
    assert response.status_code == 404

def test_register_stores_no_plaintext_password():
    response = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert response.status_code == 201
    record = users["a@example.com"]
    assert "correct-horse-battery" not in record.values()
    assert any(value.startswith("scrypt$") for value in record.values())

def test_login_accepts_correct_password():
    registered = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    response = client.post("/login", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert response.status_code == 200
    assert response.json()["user_id"] == registered.json()["id"]
    assert response.json()["token"] == "token-" + registered.json()["id"]

def test_login_rejects_wrong_password():
    registered = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert registered.status_code == 201
    response = client.post("/login", json={"email": "a@example.com", "password": "wrong-horse-battery"})
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid credentials"}

def test_register_rejects_case_variant_duplicate():
    first = client.post("/users", json={"email": "A@example.com", "password": "correct-horse-battery"})
    assert first.status_code == 201
    response = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert response.status_code == 409
    assert response.json() == {"detail": "email already registered"}

def test_login_pays_a_derivation_for_an_unknown_address(monkeypatch):
    import app.main as main
    calls = []
    original = main.verify_password
    def wrapper(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)
    monkeypatch.setattr(main, "verify_password", wrapper)
    response = client.post("/login", json={"email": "nobody@example.com", "password": "correct-horse-battery"})
    assert response.status_code == 401
    assert len(calls) == 1
    assert calls[0][1].startswith("scrypt$")

def test_register_rejects_short_password():
    response = client.post("/users", json={"email": "short@example.com", "password": "short"})
    assert response.status_code == 422

def test_register_rejects_over_long_password():
    response = client.post("/users", json={"email": "long@example.com", "password": "a" * 129})
    assert response.status_code == 422

def test_register_rejects_malformed_email():
    response = client.post("/users", json={"email": "not-an-email", "password": "correct-horse-battery"})
    assert response.status_code == 422

def test_register_echoes_canonical_email():
    response = client.post("/users", json={"email": " Bob@Example.COM ", "password": "correct-horse-battery"})
    assert response.status_code == 201
    assert response.json()["email"] == "bob@example.com"
    login = client.post("/login", json={"email": "bob@example.com", "password": "correct-horse-battery"})
    assert login.status_code == 200

def test_login_rejects_malformed_email():
    response = client.post("/login", json={"email": "not-an-email", "password": "correct-horse-battery"})
    assert response.status_code == 422

def test_password_hashes_are_salted():
    first_response = client.post("/users", json={"email": "a@example.com", "password": "correct-horse-battery"})
    second_response = client.post("/users", json={"email": "b@example.com", "password": "correct-horse-battery"})
    assert first_response.status_code == 201
    assert second_response.status_code == 201
    first = [value for value in users["a@example.com"].values() if value.startswith("scrypt$")]
    second = [value for value in users["b@example.com"].values() if value.startswith("scrypt$")]
    assert len(first) == 1
    assert len(second) == 1
    assert first[0] != second[0]
