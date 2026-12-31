import secrets
import time
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import pyotp
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .payloads import JsonBodyLimit
from .security import (
    CHALLENGE_TTL,
    COOKIE,
    DUMMY_HASH,
    PASSWORDS,
    SESSION_TTL,
    Settings,
    audit,
    pseudonym,
    set_cookie,
    token_digest,
)
from .store import account, consume, key_lock, transaction

STATIC = Path(__file__).parent / "static"


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Credentials(Input):
    handle: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_]{3,32}$")]
    password: str = Field(min_length=15, max_length=128)


class Code(Input):
    code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]


class CartChange(Input):
    quantity: int = Field(ge=0, le=20)


def new_session(conn, req, user_id, phase, now, ttl):
    conn.execute(
        "DELETE FROM sessions WHERE digest=%s",
        (token_digest(req.cookies.get(COOKIE, "")),),
    )
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions VALUES (%s,%s,%s,%s,%s)",
        (token_digest(token), user_id, phase, now + ttl, now),
    )
    return token


def create_app(settings=None, clock=None):
    settings = settings or Settings.from_env()
    clock = clock or (lambda: int(time.time()))
    cipher = Fernet(settings.key)
    app = FastAPI(title="SecureCart", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(JsonBodyLimit, limit=8192)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=[urlsplit(settings.origin).hostname]
    )

    def throttle(group, identity, maximum, duration):
        consume(
            settings,
            pseudonym(settings.key, group, identity),
            maximum,
            duration,
            clock(),
        )

    @app.middleware("http")
    async def protect(req: Request, call_next):
        try:
            if req.url.path.startswith("/api/"):
                peer = req.client.host if req.client else "local"
                await run_in_threadpool(throttle, "api", peer, 180, 60)
                if req.method not in {"GET", "HEAD", "OPTIONS"}:
                    if (
                        req.headers.get("origin") != settings.origin
                        or req.headers.get("x-securecart-request") != "1"
                    ):
                        raise HTTPException(
                            403, "Request origin or header was rejected."
                        )
                    if (
                        req.headers.get("content-type", "")
                        .split(";")[0]
                        .strip()
                        .lower()
                        != "application/json"
                    ):
                        raise HTTPException(415, "Send application/json.")
            res = await call_next(req)
        except HTTPException as err:
            res = JSONResponse(
                {"detail": err.detail}, status_code=err.status_code, headers=err.headers
            )
        res.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return res

    @app.exception_handler(RequestValidationError)
    async def invalid(req, err):
        return JSONResponse({"detail": "Invalid request fields."}, status_code=422)

    @app.get("/")
    def home():
        return FileResponse(STATIC / "index.html")

    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")

    @app.get("/api/catalog")
    def catalog():
        with transaction(settings) as db:
            return db.execute("SELECT * FROM products ORDER BY id").fetchall()

    @app.post("/api/register", status_code=201)
    def register(data: Credentials, req: Request, response: Response):
        handle = data.handle.lower()
        throttle("register", req.client.host, 8, 600)
        seed, uid = pyotp.random_base32(), uuid4()
        with transaction(settings) as db:
            created = db.execute(
                """
                INSERT INTO accounts(id,handle,pass_hash,encrypted_seed) VALUES (%s,%s,%s,%s)
                ON CONFLICT(handle) DO NOTHING RETURNING id
            """,
                (
                    uid,
                    handle,
                    PASSWORDS.hash(data.password),
                    cipher.encrypt(seed.encode()).decode(),
                ),
            ).fetchone()
            if not created:
                raise HTTPException(409, "Choose another handle or sign in.")
            token = new_session(db, req, uid, "challenge", clock(), CHALLENGE_TTL)
        set_cookie(response, token, CHALLENGE_TTL)
        audit(settings.key, "registration", uid)
        return {"stage": "enroll", "setup_key": seed}

    @app.post("/api/login")
    def login(data: Credentials, req: Request, response: Response):
        handle = data.handle.lower()
        throttle("password-ip", req.client.host, 30, 300)
        throttle("password-handle", handle, 8, 300)
        with transaction(settings) as db:
            user = db.execute(
                "SELECT * FROM accounts WHERE handle=%s", (handle,)
            ).fetchone()
            try:
                PASSWORDS.verify(
                    user["pass_hash"] if user else DUMMY_HASH, data.password
                )
            except VerifyMismatchError:
                audit(settings.key, "password_denied")
                raise HTTPException(401, "Sign-in details were rejected.") from None
            if not user:
                raise HTTPException(401, "Sign-in details were rejected.")
            token = new_session(
                db, req, user["id"], "challenge", clock(), CHALLENGE_TTL
            )
            result = {"stage": "verify"}
            if not user["enrolled"]:
                result = {
                    "stage": "enroll",
                    "setup_key": cipher.decrypt(
                        user["encrypted_seed"].encode()
                    ).decode(),
                }
        set_cookie(response, token, CHALLENGE_TTL)
        return result

    @app.post("/api/verify")
    def verify(data: Code, req: Request, response: Response):
        now = clock()
        # Resolve the challenge first, then commit the attempt counter independently.
        with transaction(settings) as db:
            uid = account(db, req, now, "challenge")["id"]
        throttle("mfa-account", uid, 5, 300)
        with transaction(settings) as db:
            account(db, req, clock(), "challenge")
            user = db.execute(
                "SELECT * FROM accounts WHERE id=%s FOR UPDATE", (uid,)
            ).fetchone()
            totp = pyotp.TOTP(cipher.decrypt(user["encrypted_seed"].encode()).decode())
            step = now // totp.interval
            accepted = next(
                (
                    s
                    for s in (step, step - 1)
                    if s > user["last_step"]
                    and secrets.compare_digest(totp.at(s * totp.interval), data.code)
                ),
                None,
            )
            if accepted is None:
                audit(settings.key, "mfa_denied", uid)
                raise HTTPException(401, "Use a fresh authenticator code.")
            db.execute(
                "UPDATE accounts SET enrolled=true,last_step=%s WHERE id=%s",
                (accepted, uid),
            )
            token = new_session(db, req, uid, "active", now, SESSION_TTL)
        set_cookie(response, token, SESSION_TTL)
        audit(settings.key, "signed_in", uid)
        return {"handle": user["handle"], "role": user["role"]}

    @app.get("/api/me")
    def me(req: Request):
        with transaction(settings) as db:
            row = account(db, req, clock())
            return {"handle": row["handle"], "role": row["role"]}

    @app.post("/api/logout", status_code=204)
    def logout(req: Request, response: Response):
        with transaction(settings) as db:
            db.execute(
                "DELETE FROM sessions WHERE digest=%s",
                (token_digest(req.cookies.get(COOKIE, "")),),
            )
        response.delete_cookie(
            COOKIE, path="/", secure=True, httponly=True, samesite="strict"
        )

    @app.put("/api/cart/{product_id}")
    def change_cart(product_id: int, data: CartChange, req: Request):
        with transaction(settings) as db:
            uid = account(db, req, clock(), role="customer")["id"]
            key_lock(db, "cart", uid)
            if not db.execute(
                "SELECT 1 FROM products WHERE id=%s", (product_id,)
            ).fetchone():
                raise HTTPException(404, "Product unavailable.")
            if data.quantity:
                db.execute(
                    """INSERT INTO cart VALUES (%s,%s,%s) ON CONFLICT(account_id,product_id)
                              DO UPDATE SET quantity=EXCLUDED.quantity""",
                    (uid, product_id, data.quantity),
                )
            else:
                db.execute(
                    "DELETE FROM cart WHERE account_id=%s AND product_id=%s",
                    (uid, product_id),
                )
        return {"quantity": data.quantity}

    def cart_items(db, uid):
        return db.execute(
            """SELECT p.id AS product_id,p.name,p.price_cents AS unit_cents,c.quantity
                             FROM cart c JOIN products p ON p.id=c.product_id
                             WHERE c.account_id=%s ORDER BY p.id""",
            (uid,),
        ).fetchall()

    @app.get("/api/cart")
    def cart(req: Request):
        with transaction(settings) as db:
            return cart_items(db, account(db, req, clock(), role="customer")["id"])

    @app.post("/api/orders", status_code=201)
    def checkout(req: Request, data: Input):
        with transaction(settings) as db:
            uid = account(db, req, clock(), role="customer")["id"]
            key_lock(db, "cart", uid)
            items = cart_items(db, uid)
            if not items:
                raise HTTPException(409, "Your cart is empty.")
            order_id = uuid4()
            total = sum(item["unit_cents"] * item["quantity"] for item in items)
            db.execute(
                "INSERT INTO orders VALUES (%s,%s,%s,%s,'placed')",
                (order_id, uid, total, clock()),
            )
            for item in items:
                db.execute(
                    "INSERT INTO order_items VALUES (%s,%s,%s,%s,%s)",
                    (
                        order_id,
                        item["product_id"],
                        item["name"],
                        item["unit_cents"],
                        item["quantity"],
                    ),
                )
            db.execute("DELETE FROM cart WHERE account_id=%s", (uid,))
        audit(settings.key, "order_placed", uid)
        return {"id": order_id, "total_cents": total, "status": "placed"}

    @app.get("/api/orders")
    def orders(req: Request):
        with transaction(settings) as db:
            user = account(db, req, clock())
            if user["role"] == "staff":
                return db.execute(
                    "SELECT id,total_cents,status FROM orders ORDER BY created_at DESC,id DESC LIMIT 100"
                ).fetchall()
            return db.execute(
                """SELECT id,total_cents,status FROM orders WHERE account_id=%s
                                 ORDER BY created_at DESC,id DESC LIMIT 100""",
                (user["id"],),
            ).fetchall()

    @app.get("/api/orders/{order_id}")
    def detail(order_id: UUID, req: Request):
        with transaction(settings) as db:
            user = account(db, req, clock())
            order = db.execute(
                """SELECT id,total_cents,status FROM orders WHERE id=%s
                                  AND (account_id=%s OR %s='staff')""",
                (order_id, user["id"], user["role"]),
            ).fetchone()
            if not order:
                raise HTTPException(404, "Order unavailable.")
            order["items"] = db.execute(
                """SELECT product_id,name,unit_cents,quantity FROM order_items
                                           WHERE order_id=%s ORDER BY product_id""",
                (order_id,),
            ).fetchall()
            return order

    @app.post("/api/orders/{order_id}/ship")
    def ship(order_id: UUID, req: Request, data: Input):
        with transaction(settings) as db:
            uid = account(db, req, clock(), role="staff")["id"]
            row = db.execute(
                "UPDATE orders SET status='shipped' WHERE id=%s RETURNING id,status",
                (order_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Order unavailable.")
        audit(settings.key, "order_shipped", uid)
        return row

    return app
