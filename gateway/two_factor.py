"""2FA for sensitive downloads.

Factor 1 (knowledge):  password, stored as PBKDF2-HMAC-SHA256 + random salt.
Factor 2 (possession): challenge-response. Server sends a random challenge;
the client answers HMAC-SHA256(key_file_secret, challenge). The secret in the
key file never crosses the wire, and each challenge is single-use + short-lived.
"""
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

PBKDF2_ITERATIONS = 200_000


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def compute_response(keyfile_secret: bytes, challenge: bytes) -> str:
    """CLIENT side: what the user's key file computes."""
    return hmac.new(keyfile_secret, challenge, hashlib.sha256).hexdigest()


class UserStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self._users = {}
        if self.path and self.path.exists():
            self._users = json.loads(self.path.read_text())

    def _save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._users))

    def add_user(self, username: str, password: str, keyfile_secret: bytes) -> None:
        salt = secrets.token_bytes(16)
        self._users[username] = {
            "salt": salt.hex(),
            "hash": _hash_password(password, salt).hex(),
            "keyfile": keyfile_secret.hex(),
        }
        self._save()

    def verify_password(self, username: str, password: str) -> bool:
        rec = self._users.get(username)
        salt = bytes.fromhex(rec["salt"]) if rec else b"\0" * 16
        expected = bytes.fromhex(rec["hash"]) if rec else b"\0" * 32
        # hash even for unknown users so timing doesn't reveal valid usernames
        digest = _hash_password(password, salt)
        return hmac.compare_digest(digest, expected) and rec is not None

    def keyfile_secret(self, username: str) -> bytes:
        return bytes.fromhex(self._users[username]["keyfile"])


class TwoFactor:
    def __init__(self, users: UserStore, ttl_seconds=30, clock=time.monotonic):
        self.users = users
        self.ttl = ttl_seconds
        self._clock = clock
        self._pending = {}  # challenge_id -> (username, challenge, expires)

    def begin(self, username: str, password: str):
        """Step 1: check the password; on success return (challenge_id, challenge_hex)."""
        if not self.users.verify_password(username, password):
            return None
        now = self._clock()
        self._pending = {k: v for k, v in self._pending.items() if v[2] > now}
        if len(self._pending) >= 1000:  # bound memory
            return None
        cid = secrets.token_urlsafe(16)
        challenge = secrets.token_bytes(32)
        self._pending[cid] = (username, challenge, now + self.ttl)
        return cid, challenge.hex()

    def finish(self, challenge_id: str, response_hex: str):
        """Step 2: verify the answer. Returns the username, or None. Single use."""
        rec = self._pending.pop(challenge_id, None)
        if rec is None:
            return None
        username, challenge, expires = rec
        if self._clock() > expires:
            return None
        expected = compute_response(self.users.keyfile_secret(username), challenge)
        if hmac.compare_digest(expected.encode(), str(response_hex).lower().encode()):
            return username
        return None
