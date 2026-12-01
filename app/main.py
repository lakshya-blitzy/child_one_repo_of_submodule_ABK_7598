import base64
import hashlib
import hmac
import secrets
import threading
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr, Field, field_validator
from uuid import uuid4

app = FastAPI(title="Customer Orders API")
users, products, orders = {}, {}, {}

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128
SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN, SALT_BYTES = 2**14, 8, 5, 32, 16
REGISTER_LOCK = threading.Lock()

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, key = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(key)
        derived = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=len(expected))
    except (ValueError, TypeError, AttributeError):
        return False
    return hmac.compare_digest(derived, expected)

DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("email")
    @classmethod
    def normalise_email(cls, value: str) -> str:
        return value.strip().lower()

class ProductRequest(BaseModel):
    name: str
    price: float
    stock: int

class OrderRequest(BaseModel):
    product_id: str
    quantity: int

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/users", status_code=201)
def register(payload: RegisterRequest):
    if payload.email in users:
        raise HTTPException(409, "email already registered")
    user_id = str(uuid4())
    password_hash = hash_password(payload.password)
    with REGISTER_LOCK:
        if payload.email in users:
            raise HTTPException(409, "email already registered")
        users[payload.email] = {"id": user_id, "password_hash": password_hash}
    return {"id": user_id, "email": payload.email}

@app.post("/login")
def login(payload: RegisterRequest):
    user = users.get(payload.email)
    stored = (user.get("password_hash") if user else None) or DUMMY_PASSWORD_HASH
    matched = verify_password(payload.password, stored)
    if not user or not user.get("id") or not matched:
        raise HTTPException(401, "invalid credentials")
    return {"user_id": user["id"], "token": f"token-{user['id']}"}

@app.post("/products", status_code=201)
def create_product(payload: ProductRequest):
    product_id = str(uuid4())
    products[product_id] = payload.model_dump()
    return {"id": product_id, **products[product_id]}

@app.get("/products")
def list_products():
    return [{"id": key, **value} for key, value in products.items()]

@app.post("/orders", status_code=201)
def create_order(payload: OrderRequest):
    product = products.get(payload.product_id)
    if product is None:
        raise HTTPException(404, "product not found")
    if payload.quantity <= 0:
        raise HTTPException(400, "quantity must be positive")
    if product["stock"] < payload.quantity:
        raise HTTPException(409, "insufficient stock")
    product["stock"] -= payload.quantity
    order_id = str(uuid4())
    orders[order_id] = {
        "id": order_id,
        "product_id": payload.product_id,
        "quantity": payload.quantity,
        "total": round(product["price"] * payload.quantity, 2),
    }
    return orders[order_id]

@app.get("/orders/{order_id}")
def get_order(order_id: str):
    if order_id not in orders:
        raise HTTPException(404, "order not found")
    return orders[order_id]
