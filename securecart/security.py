"""Secrets and session policy. The service never stores a bearer cookie verbatim."""

import base64
import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from argon2 import PasswordHasher, Type
from cryptography.fernet import Fernet

COOKIE = "__Host-securecart"
CHALLENGE_TTL = 300
SESSION_TTL = 8 * 3600
IDLE_TTL = 20 * 60
PASSWORDS = PasswordHasher(time_cost=2, memory_cost=32768, parallelism=1, type=Type.ID)
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))
LOG = logging.getLogger("securecart.audit")
LOG.setLevel(logging.INFO)
if not LOG.handlers:
    stream = logging.StreamHandler()
    stream.setFormatter(logging.Formatter("%(asctime)s %(name)s %(message)s"))
    LOG.addHandler(stream)


@dataclass(frozen=True)
class Settings:
    database: str
    origin: str
    key: bytes

    def __post_init__(self):
        url = urlsplit(self.origin)
        if (
            url.scheme not in {"https", "http"}
            or not url.hostname
            or url.username
            or url.password
            or url.path
            or url.query
            or url.fragment
        ):
            raise ValueError("APP_ORIGIN must be a single exact origin")
        if url.scheme == "http" and url.hostname not in {"localhost", "127.0.0.1"}:
            raise ValueError("HTTP is supported only on loopback")
        Fernet(self.key)

    @classmethod
    def from_env(cls):
        return cls(
            os.environ["DATABASE_URL"],
            os.environ["APP_ORIGIN"],
            os.environ["APP_KEY"].encode(),
        )


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def pseudonym(key, scope, value):
    data = (scope + "\x00" + str(value)).encode()
    return hmac.new(base64.urlsafe_b64decode(key), data, hashlib.sha256).hexdigest()


def audit(key, event, actor=None):
    # Call sites supply constant event names and an internal UUID only.
    label = pseudonym(key, "audit", actor)[:16] if actor else "-"
    LOG.info("event=%s actor=%s", event, label)


def set_cookie(response, token, ttl):
    response.set_cookie(
        COOKIE,
        token,
        max_age=ttl,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
