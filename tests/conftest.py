import os

import psycopg
import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict

from securecart.app import create_app
from securecart.security import Settings

ORIGIN = "https://testserver"
HEADERS = {"origin": ORIGIN, "x-securecart-request": "1"}
PASSWORD = "an invented demo passphrase"


@pytest.fixture
def lab():
    owner = os.environ["SECURECART_TEST_OWNER"]
    runtime = os.environ["SECURECART_TEST_DB"]
    for dsn in (owner, runtime):
        if conninfo_to_dict(dsn).get("dbname") != "securecart_test":
            raise ValueError(
                "Tests require a dedicated database named securecart_test."
            )
    with psycopg.connect(owner) as db:
        db.execute("TRUNCATE accounts,sessions,limits,cart,orders,order_items CASCADE")
    now = [1_740_000_000]
    settings = Settings(runtime, ORIGIN, Fernet.generate_key())
    app = create_app(settings, lambda: now[0])
    return {"owner": owner, "settings": settings, "app": app, "now": now}


def client(lab):
    return TestClient(lab["app"], base_url=ORIGIN, headers=HEADERS)


def signup(c, handle="buyer"):
    res = c.post("/api/register", json={"handle": handle, "password": PASSWORD})
    assert res.status_code == 201, res.status_code
    return res.json()["setup_key"]


def verify(c, seed, lab):
    return c.post("/api/verify", json={"code": pyotp.TOTP(seed).at(lab["now"][0])})


def member(lab, name="buyer"):
    c = client(lab)
    seed = signup(c, name)
    assert verify(c, seed, lab).status_code == 200
    return c, seed


def order(c, qty=2):
    assert c.put("/api/cart/1", json={"quantity": qty}).is_success
    res = c.post("/api/orders", json={})
    assert res.status_code == 201
    return res.json()


def stored(lab, statement, args=()):
    with psycopg.connect(lab["owner"]) as db:
        return db.execute(statement, args).fetchall()
