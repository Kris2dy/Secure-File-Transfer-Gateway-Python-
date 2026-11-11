"""API key issuing, verification, and revocation using HMAC-SHA256.

Token format:  <base64url(payload JSON)>.<base64url(HMAC-SHA256 of the payload part)>

The payload carries: key id, permissions, max file size, expiry. The server
secret never leaves the gateway. Because the key is signed, the gateway can
verify it without a database; only revocations need to be remembered.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

VALID_PERMISSIONS = frozenset({"upload", "download"})
MIN_SECRET_BYTES = 32


class ApiKeyError(Exception):
    """Raised for any invalid key.

    `code` is for server-side logs only. The gateway should send the client a
    generic 401/403 so attackers learn nothing about why a key failed.
    """

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class KeyClaims:
    key_id: str
    permissions: frozenset
    max_file_size: int
    expires_at: int


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_or_create_secret(path) -> bytes:
    """Load the HMAC signing secret from a file, creating it (0600) if missing.

    Keep this file OUT of git (add it to .gitignore).
    """
    p = Path(path)
    if p.exists():
        secret = p.read_bytes()
        if len(secret) < MIN_SECRET_BYTES:
            raise ValueError("secret file is too short")
        return secret
    secret = secrets.token_bytes(MIN_SECRET_BYTES)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secret)
    return secret


class ApiKeyManager:
    def __init__(self, secret: bytes, revocation_file: Optional[str] = None):
        if len(secret) < MIN_SECRET_BYTES:
            raise ValueError(f"secret must be at least {MIN_SECRET_BYTES} bytes")
        self._secret = secret
        self._revocation_file = Path(revocation_file) if revocation_file else None
        self._revoked = set()
        if self._revocation_file and self._revocation_file.exists():
            self._revoked = set(json.loads(self._revocation_file.read_text()))

    # ---- internals -------------------------------------------------------
    def _sign(self, payload_b64: str) -> bytes:
        return hmac.new(
            self._secret, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()

    # ---- public API ------------------------------------------------------
    def issue(
        self,
        permissions: Iterable[str],
        max_file_size: int,
        ttl_seconds: int,
    ) -> str:
        perms = frozenset(permissions)
        if not perms or not perms <= VALID_PERMISSIONS:
            raise ValueError(f"permissions must be a non-empty subset of {sorted(VALID_PERMISSIONS)}")
        if max_file_size <= 0 or ttl_seconds <= 0:
            raise ValueError("max_file_size and ttl_seconds must be positive")

        claims = {
            "kid": secrets.token_hex(8),
            "perm": sorted(perms),
            "max": int(max_file_size),
            "exp": int(time.time()) + int(ttl_seconds),
        }
        payload_b64 = _b64e(
            json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        return f"{payload_b64}.{_b64e(self._sign(payload_b64))}"

    def verify(
        self,
        token: str,
        required_permission: Optional[str] = None,
        file_size: Optional[int] = None,
    ) -> KeyClaims:
        """Return the key's claims, or raise ApiKeyError.

        Check order: format -> signature -> parse -> expiry -> revocation
        -> permission -> size. The signature is checked BEFORE the payload
        is trusted or parsed.
        """
        try:
            payload_b64, sig_b64 = token.split(".")
            presented_sig = _b64d(sig_b64)
        except (ValueError, AttributeError, TypeError):
            raise ApiKeyError("malformed")

        if not hmac.compare_digest(self._sign(payload_b64), presented_sig):
            raise ApiKeyError("bad_signature")

        try:
            data = json.loads(_b64d(payload_b64))
            claims = KeyClaims(
                key_id=str(data["kid"]),
                permissions=frozenset(data["perm"]),
                max_file_size=int(data["max"]),
                expires_at=int(data["exp"]),
            )
        except (ValueError, KeyError, TypeError):
            raise ApiKeyError("bad_payload")

        if time.time() >= claims.expires_at:
            raise ApiKeyError("expired")
        if claims.key_id in self._revoked:
            raise ApiKeyError("revoked")
        if required_permission is not None and required_permission not in claims.permissions:
            raise ApiKeyError("permission_denied")
        if file_size is not None and file_size > claims.max_file_size:
            raise ApiKeyError("file_too_large")
        return claims

    def revoke(self, key_id: str) -> None:
        self._revoked.add(key_id)
        if self._revocation_file:
            self._revocation_file.parent.mkdir(parents=True, exist_ok=True)
            self._revocation_file.write_text(json.dumps(sorted(self._revoked)))