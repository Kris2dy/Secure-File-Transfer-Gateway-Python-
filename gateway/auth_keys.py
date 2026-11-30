"""HMAC-SHA256 signed API keys with permissions (RBAC), expiry and revocation.
 
Key format:  <base64url(JSON payload)>.<hex HMAC-SHA256(secret, payload)>
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
 
UPLOAD = "upload"
DOWNLOAD = "download"
# INTEGRATION FIX (Person A, 2026-11-26): UPLOAD/DOWNLOAD constants added
# because gateway_server.py imports them; the values are unchanged.
VALID_PERMISSIONS = {UPLOAD, DOWNLOAD}
 
 
class ApiKeyError(Exception):
    """Raised for any key problem. `code` says why (for logs/tests);
    the gateway only shows clients a generic message."""
 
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
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")
 
 
def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
 
 
def load_or_create_secret(path) -> bytes:
    """Server signing secret. Keep it in secrets/ (git-ignored)."""
    path = Path(path)
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_bytes(32)
    path.write_text(value.hex())
    return value
 
 
class ApiKeyManager:
    def __init__(self, secret: bytes, revocation_file=None):
        if len(secret) < 32:
            raise ValueError("secret must be at least 32 bytes")
        self._secret = secret
        self._revocation_file = Path(revocation_file) if revocation_file else None
        self._revoked = set()
        self._revocation_mtime = None
        self._reload_revocations()

    def _reload_revocations(self) -> None:
        """Person B fix: re-read the revocation list when the file changes, so
        `python -m gateway.admin revoke` takes effect on a RUNNING gateway
        (before, the list was only read at start-up and a revoked key kept
        working until restart)."""
        f = self._revocation_file
        if not f or not f.exists():
            return
        mtime = f.stat().st_mtime_ns
        if mtime != self._revocation_mtime:
            self._revoked |= set(json.loads(f.read_text()))
            self._revocation_mtime = mtime
 
    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()
 
    def issue(self, permissions, max_file_size: int, ttl_seconds: int) -> str:
        perms = set(permissions)
        if not perms or not perms <= VALID_PERMISSIONS:
            raise ValueError(f"permissions must be a non-empty subset of {VALID_PERMISSIONS}")
        claims = {
            "kid": secrets.token_hex(8),
            "perm": sorted(perms),
            "max": int(max_file_size),
            "exp": int(time.time()) + int(ttl_seconds),
        }
        payload = _b64e(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        return f"{payload}.{self._sign(payload)}"
 
    def verify(self, token, required_permission=None, file_size=None) -> KeyClaims:
        if not isinstance(token, str):
            raise ApiKeyError("malformed")
        parts = token.split(".")
        if len(parts) != 2 or not all(parts):
            raise ApiKeyError("malformed")
        payload, sig = parts
        # check the signature (constant time) BEFORE trusting anything inside
        if not hmac.compare_digest(self._sign(payload).encode(), sig.encode()):
            raise ApiKeyError("bad_signature")
        try:
            c = json.loads(_b64d(payload))
            claims = KeyClaims(c["kid"], frozenset(c["perm"]), int(c["max"]), int(c["exp"]))
        except Exception:
            raise ApiKeyError("malformed") from None
        if time.time() >= claims.expires_at:
            raise ApiKeyError("expired")
        self._reload_revocations()
        if claims.key_id in self._revoked:
            raise ApiKeyError("revoked")
        if required_permission is not None and required_permission not in claims.permissions:
            raise ApiKeyError("permission_denied")
        if file_size is not None and file_size > claims.max_file_size:
            raise ApiKeyError("file_too_large")
        return claims
 

    def revoke(self, key_id: str) -> None:
        self._reload_revocations()  # don't drop ids revoked by another process
        self._revoked.add(key_id)
        if self._revocation_file:
            self._revocation_file.parent.mkdir(parents=True, exist_ok=True)
            self._revocation_file.write_text(json.dumps(sorted(self._revoked)))
            self._revocation_mtime = self._revocation_file.stat().st_mtime_ns


KeyManager = ApiKeyManager
InvalidKey = ApiKeyError
