"""Single-use RS256 tokens, each tied to one exact tool call."""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "gatekeeper"
MAX_TTL_SECONDS = 30
DEFAULT_TTL_SECONDS = 20
CLOCK_SKEW_SECONDS = 2


class TokenError(Exception):
    """The token was refused. `rule` is a short, stable code."""

    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(reason)
        self.rule = rule
        self.reason = reason


def hash_args(args: dict[str, Any]) -> str:
    """Hash the arguments so that key order and spacing do not matter."""
    text = json.dumps(
        args, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return hashlib.sha256(text.encode()).hexdigest()


def is_plain_json(value: Any) -> bool:
    """Is this only JSON types, with text keys and finite numbers?"""
    if value is None or isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return abs(value) < 10**1000  # far beyond any use, and safe to print
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, list):
        return all(is_plain_json(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and is_plain_json(item) for key, item in value.items())
    return False


def generate_keys() -> tuple[bytes, bytes]:
    """Return a new (private, public) RSA key pair as PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def _pem(key: bytes | str) -> bytes:
    return key.encode() if isinstance(key, str) else key


def load_private_key(pem: bytes | str) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(_pem(pem), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Gatekeeper needs an RSA private key. Make one with: gatekeeper init")
    return key


def load_public_key(pem: bytes | str) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(_pem(pem))
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Gatekeeper needs an RSA public key.")
    return key


def write_keys(folder: str | Path) -> tuple[Path, Path]:
    """Create private.pem (owner-only) and public.pem. Never overwrites a key."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    private_path, public_path = folder / "private.pem", folder / "public.pem"
    private, public = generate_keys()
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as file:
        file.write(private)
    public_path.write_bytes(public)
    return private_path, public_path


@dataclass(frozen=True)
class IssuedToken:
    value: str
    id: str
    expires_at: int


class TokenIssuer:
    """Signs tokens. Only the gate holds the private key."""

    def __init__(self, private_key: bytes | str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        if not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be between 1 and {MAX_TTL_SECONDS}")
        self._key = load_private_key(private_key)
        self.ttl_seconds = ttl_seconds

    def issue(self, tool: str, args: dict[str, Any]) -> IssuedToken:
        now = int(time.time())
        token_id = uuid.uuid4().hex
        expires_at = now + self.ttl_seconds
        claims = {
            "iss": ISSUER,
            "aud": tool,
            "iat": now,
            "exp": expires_at,
            "jti": token_id,
            "args_sha256": hash_args(args),
        }
        return IssuedToken(jwt.encode(claims, self._key, algorithm="RS256"), token_id, expires_at)


class ReplayStore(Protocol):
    def use(self, token_id: str, expires_at: int) -> bool:
        """Record a token as used. Return False if it was used before."""


class MemoryReplayStore:
    """Remembers used tokens in this process only."""

    def __init__(self) -> None:
        self._used: dict[str, int] = {}
        self._next_cleanup = 0.0
        self._lock = threading.Lock()

    def use(self, token_id: str, expires_at: int) -> bool:
        now = time.time()
        with self._lock:
            if now >= self._next_cleanup:
                self._used = {key: end for key, end in self._used.items() if end >= now}
                self._next_cleanup = now + 1
            if token_id in self._used:
                return False
            self._used[token_id] = expires_at
            return True


class SQLiteReplayStore:
    """Remembers used tokens across processes on one machine, and restarts."""

    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS used (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)"
            )
        connection.close()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def use(self, token_id: str, expires_at: int) -> bool:
        connection = self._connect()
        try:
            with connection:
                connection.execute("DELETE FROM used WHERE expires_at < ?", (int(time.time()),))
                connection.execute("INSERT INTO used VALUES (?, ?)", (token_id, expires_at))
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            connection.close()


class TokenVerifier:
    """Checks tokens. Needs only the public key, so it cannot create them."""

    def __init__(self, public_key: bytes | str, replay_store: ReplayStore | None = None) -> None:
        self._key = load_public_key(public_key)
        self._replay = replay_store or MemoryReplayStore()

    def verify(self, token: str | None, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Return the claims, or raise TokenError. A token passes only once."""
        if not token:
            raise TokenError("missing_token", "This tool needs a Gatekeeper token.")
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["RS256"],
                audience=tool,
                issuer=ISSUER,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["aud", "exp", "iat", "iss", "jti", "args_sha256"]},
            )
        except jwt.ExpiredSignatureError as error:
            raise TokenError("token_expired", "This token has expired.") from error
        except jwt.InvalidAudienceError as error:
            raise TokenError("wrong_tool", "This token is for a different tool.") from error
        except jwt.PyJWTError as error:
            raise TokenError("invalid_token", "This token is not valid.") from error
        if claims["exp"] - claims["iat"] > MAX_TTL_SECONDS:
            raise TokenError("invalid_token", "This token lives too long.")
        try:
            matches = claims["args_sha256"] == hash_args(args)
        except (TypeError, ValueError, RecursionError):
            matches = False
        if not matches:
            raise TokenError("args_changed", "This token is for different arguments.")
        # Last, so a failed check never burns a valid token.
        if not self._replay.use(claims["jti"], claims["exp"] + CLOCK_SKEW_SECONDS):
            raise TokenError("token_already_used", "This token was already used.")
        return claims
