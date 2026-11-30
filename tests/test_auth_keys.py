"""Unit tests for gateway/auth_keys.py (HMAC-SHA256 API keys, RBAC, expiry,
revocation). Converted from pytest to unittest so they run with the rest:

    python -m unittest discover -s tests -t . -v
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gateway.auth_keys import ApiKeyError, ApiKeyManager

SECRET = b"x" * 32


class TestApiKeys(unittest.TestCase):
    def setUp(self):
        self.mgr = ApiKeyManager(SECRET)

    def assertKeyError(self, code, fn, *args, **kwargs):
        with self.assertRaises(ApiKeyError) as cm:
            fn(*args, **kwargs)
        if code is not None:
            self.assertEqual(cm.exception.code, code)

    def test_valid_key_verifies(self):
        token = self.mgr.issue(["upload"], max_file_size=1000, ttl_seconds=60)
        claims = self.mgr.verify(token, required_permission="upload", file_size=500)
        self.assertEqual(claims.permissions, frozenset({"upload"}))
        self.assertEqual(claims.max_file_size, 1000)

    def test_wrong_permission_rejected(self):
        token = self.mgr.issue(["upload"], 1000, 60)
        self.assertKeyError("permission_denied", self.mgr.verify, token,
                            required_permission="download")

    def test_file_too_large_rejected(self):
        token = self.mgr.issue(["upload"], 1000, 60)
        self.assertKeyError("file_too_large", self.mgr.verify, token,
                            required_permission="upload", file_size=1001)

    def test_expired_key_rejected(self):
        token = self.mgr.issue(["upload"], 1000, 60)
        with mock.patch("gateway.auth_keys.time.time", return_value=10**12):
            self.assertKeyError("expired", self.mgr.verify, token)

    def test_revoked_key_rejected(self):
        token = self.mgr.issue(["upload"], 1000, 60)
        self.mgr.revoke(self.mgr.verify(token).key_id)
        self.assertKeyError("revoked", self.mgr.verify, token)

    def test_tampered_payload_rejected(self):
        token = self.mgr.issue(["upload"], 1000, 60)
        payload, sig = token.split(".")
        flipped = ("A" if payload[0] != "A" else "B") + payload[1:]
        self.assertKeyError("bad_signature", self.mgr.verify, f"{flipped}.{sig}")

    def test_privilege_escalation_by_editing_claims_rejected(self):
        """Rewriting the payload to add 'download' breaks the HMAC."""
        import base64, json
        token = self.mgr.issue(["upload"], 1000, 60)
        payload, sig = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        claims["perm"] = ["download", "upload"]
        forged = base64.urlsafe_b64encode(
            json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()).decode().rstrip("=")
        self.assertKeyError("bad_signature", self.mgr.verify, f"{forged}.{sig}")

    def test_key_from_other_secret_rejected(self):
        token = ApiKeyManager(b"y" * 32).issue(["upload"], 1000, 60)
        self.assertKeyError("bad_signature", self.mgr.verify, token)

    def test_malformed_rejected(self):
        for junk in ["", "abc", "a.b.c", "....", None, 12345]:
            with self.subTest(junk=junk):
                self.assertKeyError(None, self.mgr.verify, junk)

    def test_bad_permissions_cannot_be_issued(self):
        for perms in ([], ["admin"], ["upload", "delete"]):
            with self.subTest(perms=perms), self.assertRaises(ValueError):
                self.mgr.issue(perms, 1000, 60)

    def test_revocation_persists(self):
        with tempfile.TemporaryDirectory() as d:
            f = str(Path(d) / "revoked.json")
            m1 = ApiKeyManager(SECRET, revocation_file=f)
            token = m1.issue(["download"], 1000, 60)
            m1.revoke(m1.verify(token).key_id)
            m2 = ApiKeyManager(SECRET, revocation_file=f)
            self.assertKeyError("revoked", m2.verify, token)

    def test_revocation_reaches_running_manager(self):
        """Revoking from another process (the admin CLI) must affect a
        manager that is already running, without a restart."""
        with tempfile.TemporaryDirectory() as d:
            f = str(Path(d) / "revoked.json")
            running = ApiKeyManager(SECRET, revocation_file=f)
            token = running.issue(["download"], 1000, 60)
            running.verify(token)                      # works before
            admin = ApiKeyManager(SECRET, revocation_file=f)
            admin.revoke(admin.verify(token).key_id)
            self.assertKeyError("revoked", running.verify, token)

    def test_short_secret_rejected(self):
        with self.assertRaises(ValueError):
            ApiKeyManager(b"short")


if __name__ == "__main__":
    unittest.main()
