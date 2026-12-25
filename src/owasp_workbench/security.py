"""Password hashing (PBKDF2), opaque session tokens, and seed users."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3

ITERATIONS = 600_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _algo, iterations, salt_hex, digest_hex = stored.split("$", 3)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def seed_users(conn: sqlite3.Connection, passwords: dict[str, str]) -> None:
    for username, role, password in (
        ("admin", "admin", passwords["admin"]),
        ("analyst", "analyst", passwords["analyst"]),
        ("viewer", "viewer", passwords["viewer"]),
    ):
        conn.execute(
            "INSERT OR IGNORE INTO users(username, role, password_hash) VALUES (?, ?, ?)",
            (username, role, hash_password(password)),
        )
    conn.commit()
