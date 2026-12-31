from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from conftest import PASSWORD, client, member, order, stored, verify


def test_catalog_and_guest_access(lab):
    c = client(lab)
    assert len(c.get("/api/catalog").json()) == 3
    assert (
        c.get("/api/cart").status_code == 401
        and c.get("/api/orders").status_code == 401
    )


def test_checkout_pricing_and_receipt(lab):
    c, _ = member(lab)
    result = order(c, 2)
    assert result["total_cents"] == 48000 and c.get("/api/cart").json() == []
    detail = c.get("/api/orders/" + result["id"]).json()
    assert (
        detail["items"][0]["quantity"] == 2
        and detail["items"][0]["unit_cents"] == 24000
    )
    assert c.post("/api/orders", json={}).status_code == 409


def test_ownership_and_staff_boundary(lab):
    a, _ = member(lab, "first")
    b, _ = member(lab, "second")
    placed = order(a)
    path = "/api/orders/" + placed["id"]
    assert b.get("/api/orders").json() == []
    expected = b.get("/api/orders/" + str(uuid4()))
    assert b.get(path).status_code == expected.status_code == 404
    assert b.get(path).json() == expected.json()
    assert a.post(path + "/ship", json={}).status_code == 403
    assert b.post(path + "/ship", json={}).status_code == 403


def test_staff_fulfilment(lab):
    buyer, _ = member(lab)
    clerk, seed = member(lab, "clerk")
    placed = order(buyer)
    stored(lab, "UPDATE accounts SET role='staff' WHERE handle='clerk' RETURNING id")
    stored(
        lab,
        "DELETE FROM sessions WHERE account_id=(SELECT id FROM accounts WHERE handle='clerk') RETURNING 1",
    )
    assert clerk.get("/api/me").status_code == 401
    lab["now"][0] += 30
    clerk.post("/api/login", json={"handle": "clerk", "password": PASSWORD})
    assert verify(clerk, seed, lab).json()["role"] == "staff"
    path = "/api/orders/" + placed["id"]
    assert clerk.get("/api/orders").json()[0]["id"] == placed["id"]
    assert clerk.get(path).status_code == 200
    assert clerk.post(path + "/ship", json={}).json()["status"] == "shipped"
    assert buyer.get(path).json()["status"] == "shipped"
    assert clerk.put("/api/cart/1", json={"quantity": 1}).status_code == 403


def test_validation_and_empty_cart(lab):
    c, _ = member(lab)
    for body in (
        {"quantity": -1},
        {"quantity": 21},
        {"quantity": True},
        {"quantity": 1, "price_cents": 1},
    ):
        assert c.put("/api/cart/1", json=body).status_code == 422
    assert c.put("/api/cart/999", json={"quantity": 1}).status_code == 404
    c.put("/api/cart/1", json={"quantity": 1})
    assert c.post("/api/orders", json={"total_cents": 1}).status_code == 422
    c.put("/api/cart/1", json={"quantity": 0})
    assert c.post("/api/orders", json={}).status_code == 409


def test_double_checkout_different_sessions_one_order(lab):
    first, seed = member(lab)
    second = client(lab)
    lab["now"][0] += 30
    second.post("/api/login", json={"handle": "buyer", "password": PASSWORD})
    verify(second, seed, lab)
    first.put("/api/cart/1", json={"quantity": 1})
    with ThreadPoolExecutor(2) as pool:
        statuses = list(
            pool.map(
                lambda c: c.post("/api/orders", json={}).status_code, [first, second]
            )
        )
    assert sorted(statuses) == [201, 409]
    assert stored(lab, "SELECT count(*) FROM orders") == [(1,)]
