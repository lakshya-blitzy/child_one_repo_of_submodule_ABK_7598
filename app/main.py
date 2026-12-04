import hashlib
import hmac
import threading

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from uuid import uuid4

from app.security import install_security

app = FastAPI(title="Customer Orders API")
install_security(app)
users, products, orders = {}, {}, {}
# The endpoints are sync def, so FastAPI runs them in a worker thread pool: a store
# check and the write it guards are one operation only while this lock spans both.
_store_lock = threading.Lock()

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

class ProductRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    price: float = Field(ge=0, le=1_000_000_000, allow_inf_nan=False)
    stock: int = Field(ge=0, le=1_000_000_000)

class OrderRequest(BaseModel):
    product_id: str = Field(min_length=1, max_length=64)
    # No lower bound: a non-positive quantity is refused by the route's own
    # 400 "quantity must be positive" branch, which the API contract fixes.
    quantity: int = Field(le=1_000_000)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/users", status_code=201)
def register(payload: RegisterRequest):
    with _store_lock:
        if payload.email in users:
            raise HTTPException(409, "email already registered")
        user_id = str(uuid4())
        users[payload.email] = {"id": user_id, "password": payload.password}
    return {"id": user_id, "email": payload.email}

# Stands in for the credential of an unknown address, so login compares whatever is
# submitted against something in every case rather than returning early.
_UNREGISTERED_CREDENTIAL = "no-account-has-this-credential"

def _credentials_match(expected: str, provided: str) -> bool:
    # Compared as fixed-width digests, so neither credential's length decides how
    # long the comparison runs.
    return hmac.compare_digest(
        hashlib.sha256(expected.encode()).digest(),
        hashlib.sha256(provided.encode()).digest(),
    )

@app.post("/login")
def login(payload: RegisterRequest):
    user = users.get(payload.email)
    expected = user["password"] if user is not None else _UNREGISTERED_CREDENTIAL
    matched = _credentials_match(expected, payload.password)
    # The comparison has already run before this test, so a wrong password and an
    # unknown address cost the same work and answer the same refusal.
    if not matched or user is None:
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
    with _store_lock:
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

# order_id stays an unconstrained string deliberately: a shape constraint would
# turn the 404 for an unknown order into a 422 and disclose identifier shape.
@app.get("/orders/{order_id}")
def get_order(order_id: str):
    if order_id not in orders:
        raise HTTPException(404, "order not found")
    return orders[order_id]

@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    # Only loc, msg and type are kept: `input` echoes the submitted value back
    # to the caller — on POST /users and POST /login that value is the
    # password — so it is dropped, as are `ctx` (the constraint that failed)
    # and `url` (a link to Pydantic's error documentation).
    return JSONResponse(
        status_code=422,
        content={
            "detail": [
                {
                    "loc": list(error["loc"]),
                    "msg": error["msg"],
                    "type": error["type"],
                }
                for error in exc.errors()
            ]
        },
    )

