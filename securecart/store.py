import hashlib
from contextlib import contextmanager

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row

from .security import COOKIE, IDLE_TTL, token_digest


@contextmanager
def transaction(settings):
    with psycopg.connect(
        settings.database, row_factory=dict_row, connect_timeout=4
    ) as conn:
        yield conn


def key_lock(conn, namespace, value):
    # Transaction-scoped across processes. Hash collisions can only serialize extra work.
    key = hashlib.sha256(f"{namespace}:{value}".encode()).digest()[:8]
    conn.execute(
        "SELECT pg_advisory_xact_lock(%s)", (int.from_bytes(key, "big", signed=True),)
    )


def account(conn, req, now, phase="active", role=None):
    digest = token_digest(req.cookies.get(COOKIE, ""))
    row = conn.execute(
        """
        SELECT a.id,a.handle,a.role,s.expires_at,s.touched_at FROM sessions s
        JOIN accounts a ON a.id=s.account_id WHERE s.digest=%s AND s.phase=%s
        FOR UPDATE OF s
    """,
        (digest, phase),
    ).fetchone()
    if (
        not row
        or row["expires_at"] <= now
        or (phase == "active" and row["touched_at"] + IDLE_TTL <= now)
    ):
        raise HTTPException(401, "Please sign in again.")
    if role and row["role"] != role:
        raise HTTPException(403, "This action requires a different role.")
    if phase == "active":
        conn.execute("UPDATE sessions SET touched_at=%s WHERE digest=%s", (now, digest))
    return row


def consume(settings, bucket, limit, seconds, now):
    # Separate transaction so a rejected password or code still consumes a request.
    with transaction(settings) as conn:
        result = conn.execute(
            """
            INSERT INTO limits(bucket, ends_at, hits) VALUES (%s,%s,1)
            ON CONFLICT(bucket) DO UPDATE SET
                hits=CASE WHEN limits.ends_at <= %s THEN 1 ELSE LEAST(limits.hits+1,1000000) END,
                ends_at=CASE WHEN limits.ends_at <= %s THEN EXCLUDED.ends_at ELSE limits.ends_at END
            RETURNING hits,ends_at
        """,
            (bucket, now + seconds, now, now),
        ).fetchone()
        if result["hits"] == 1:
            conn.execute("DELETE FROM limits WHERE ends_at <= %s", (now,))
            conn.execute("DELETE FROM sessions WHERE expires_at <= %s", (now,))
    if result["hits"] > limit:
        raise HTTPException(
            429,
            "Too many requests. Try again later.",
            headers={"Retry-After": str(max(1, result["ends_at"] - now))},
        )
