import logging
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pyotp
import pytest
from argon2 import PasswordHasher
from conftest import (
    HEADERS,
    ORIGIN,
    PASSWORD,
    client,
    member,
    order,
    signup,
    stored,
    verify,
)
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from securecart.security import COOKIE, IDLE_TTL, SESSION_TTL, Settings, token_digest


def test_registration_protects_stored_credentials(lab):
    c = client(lab)
    seed = signup(c)
    password, encrypted = stored(lab, "SELECT pass_hash,encrypted_seed FROM accounts")[
        0
    ]
    assert password.startswith("$argon2id$") and PasswordHasher().verify(
        password, PASSWORD
    )
    assert (
        seed not in encrypted
        and Fernet(lab["settings"].key).decrypt(encrypted.encode()).decode() == seed
    )
    assert c.get("/api/me").status_code == 401


def test_pending_enrollment_can_resume_after_refresh(lab):
    first = client(lab)
    seed = signup(first)
    c = client(lab)
    result = c.post("/api/login", json={"handle": "BUYER", "password": PASSWORD})
    assert result.json() == {"stage": "enroll", "setup_key": seed}
    assert verify(c, seed, lab).is_success


def test_cookie_rotation_and_logout(lab):
    c = client(lab)
    seed = signup(c)
    old = c.cookies.get(COOKIE)
    res = verify(c, seed, lab)
    current = c.cookies.get(COOKIE)
    assert res.is_success and old != current
    cookie = res.headers["set-cookie"].lower()
    assert all(v in cookie for v in ("httponly", "secure", "samesite=strict", "path=/"))
    assert "domain=" not in cookie
    assert stored(lab, "SELECT digest FROM sessions") == [(token_digest(current),)]
    other = client(lab)
    assert (
        other.get("/api/me", headers={"cookie": COOKIE + "=" + old}).status_code == 401
    )
    assert c.post("/api/logout", json={}).status_code == 204
    assert (
        other.get("/api/me", headers={"cookie": COOKIE + "=" + current}).status_code
        == 401
    )


def test_login_hides_enrolled_seed_and_rejects_reused_code(lab):
    c, seed = member(lab)
    res = c.post("/api/login", json={"handle": "buyer", "password": PASSWORD})
    assert res.json() == {"stage": "verify"}
    assert verify(c, seed, lab).status_code == 401
    lab["now"][0] += 30
    assert verify(c, seed, lab).status_code == 200


def test_invalid_password_and_unknown_handle_same_response(lab):
    c, _ = member(lab)
    states = []
    for name in ("buyer", "unknown"):
        r = c.post(
            "/api/login",
            json={"handle": name, "password": "different incorrect password"},
        )
        states.append((r.status_code, r.json()))
    assert states[0] == states[1] and states[0][0] == 401


@pytest.mark.parametrize(
    "payload",
    [
        {"handle": "new", "password": "short"},
        {"handle": "new", "password": PASSWORD, "role": "staff"},
        {"handle": "bad handle", "password": PASSWORD},
    ],
)
def test_safe_validation(lab, payload):
    r = client(lab).post("/api/register", json=payload)
    assert r.status_code == 422 and r.json() == {"detail": "Invalid request fields."}


def test_duplicate_handle_casefolded(lab):
    c = client(lab)
    signup(c)
    assert (
        c.post(
            "/api/register", json={"handle": "BUYER", "password": PASSWORD}
        ).status_code
        == 409
    )


def test_supports_punctuation_in_password(lab):
    c = client(lab)
    password = "June's paper & pencils, set #42"
    creds = {"handle": "paper", "password": password}
    assert c.post("/api/register", json=creds).status_code == 201
    assert c.post("/api/login", json=creds).status_code == 200


def test_origin_and_custom_header(lab):
    with TestClient(lab["app"], base_url=ORIGIN) as c:
        for headers in (
            {},
            {"origin": ORIGIN},
            {"origin": "https://elsewhere.example", "x-securecart-request": "1"},
        ):
            assert c.post("/api/logout", json={}, headers=headers).status_code == 403
        assert c.post("/api/logout", json={}, headers=HEADERS).status_code == 204


def test_content_type_and_body_limits(lab):
    c = client(lab)
    assert (
        c.post(
            "/api/logout", content="{}", headers={"content-type": "text/plain"}
        ).status_code
        == 415
    )
    assert (
        c.post(
            "/api/logout",
            content=b"x" * 8193,
            headers={"content-type": "application/json"},
        ).status_code
        == 413
    )


def test_host_and_cache_policy(lab):
    c = client(lab)
    r = c.get("/api/catalog")
    assert r.is_success and r.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert c.get("/", headers={"host": "other.example"}).status_code == 400


def test_nonloopback_requires_https(lab):
    with pytest.raises(ValueError):
        Settings(
            lab["settings"].database, "http://store.example", Fernet.generate_key()
        )


def test_challenge_timeout(lab):
    c = client(lab)
    seed = signup(c)
    lab["now"][0] += 300
    assert verify(c, seed, lab).status_code == 401


def test_idle_and_absolute_limits(lab):
    c, _ = member(lab)
    lab["now"][0] += IDLE_TTL
    assert c.get("/api/me").status_code == 401
    c, _ = member(lab, "another")
    lab["now"][0] += SESSION_TTL
    stored(lab, "UPDATE sessions SET touched_at=%s RETURNING 1", (lab["now"][0],))
    assert c.get("/api/me").status_code == 401


def test_mfa_counter_survives_new_password_challenge(lab):
    c = client(lab)
    seed = signup(c)
    codes = {pyotp.TOTP(seed).at(lab["now"][0] + n) for n in (-30, 0)}
    wrong = next(str(i).zfill(6) for i in range(10) if str(i).zfill(6) not in codes)
    for _ in range(5):
        assert c.post("/api/verify", json={"code": wrong}).status_code == 401
    c.post("/api/login", json={"handle": "buyer", "password": PASSWORD})
    result = verify(c, seed, lab)
    assert result.status_code == 429 and int(result.headers["retry-after"]) > 0
    lab["now"][0] += 301
    c.post("/api/login", json={"handle": "buyer", "password": PASSWORD})
    assert verify(c, seed, lab).is_success


def test_login_limit_across_clients(lab):
    for _ in range(8):
        assert (
            client(lab)
            .post("/api/login", json={"handle": "tester", "password": PASSWORD})
            .status_code
            == 401
        )
    res = client(lab).post(
        "/api/login", json={"handle": "TESTER", "password": PASSWORD}
    )
    assert res.status_code == 429
    lab["now"][0] += 300
    assert (
        client(lab)
        .post("/api/login", json={"handle": "tester", "password": PASSWORD})
        .status_code
        == 401
    )


def test_global_api_limit(lab):
    from securecart.security import pseudonym

    key = pseudonym(lab["settings"].key, "api", "testclient")
    stored(
        lab,
        "INSERT INTO limits VALUES (%s,%s,180) RETURNING hits",
        (key, lab["now"][0] + 60),
    )
    assert client(lab).get("/api/catalog").status_code == 429


def test_log_privacy(lab, caplog):
    caplog.set_level(logging.INFO, logger="securecart.audit")
    c, seed = member(lab, "private_name")
    order(c)
    log = " ".join(
        r.getMessage() for r in caplog.records if r.name == "securecart.audit"
    )
    assert "event=signed_in actor=" in log and "event=order_placed" in log
    for secret in (
        "private_name",
        PASSWORD,
        seed,
        c.cookies.get(COOKIE),
        str(stored(lab, "SELECT id FROM accounts")[0][0]),
    ):
        assert secret not in log


def test_account_cannot_grant_itself_role_or_edit_prices(lab):
    for sql in (
        "UPDATE accounts SET role='staff'",
        "UPDATE products SET price_cents=1",
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            psycopg.connect(lab["settings"].database) as db,
        ):
            db.execute(sql)


def test_concurrent_mfa_accepts_only_one_challenge(lab):
    a = client(lab)
    b = client(lab)
    seed = signup(a)
    assert b.post(
        "/api/login", json={"handle": "buyer", "password": PASSWORD}
    ).is_success
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda c: verify(c, seed, lab).status_code, [a, b]))
    assert sorted(results) == [200, 401]
