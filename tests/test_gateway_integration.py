"""End-to-end tests: gateway (Person B) + crypto pipeline (Person A).

Each test starts a real TLS gateway on a free localhost port in a temp
folder and talks to it over HTTPS with gateway.client.GatewayClient.

Run from the repo root:
    python -m unittest tests.test_gateway_integration -v
"""
import hashlib
import logging
import shutil
import tempfile
import unittest
from pathlib import Path

from crypto_pipeline import rsa_keys
from crypto_pipeline.errors import ReceiptError
from crypto_pipeline.secure_transfer import SecureFileTransfer
from gateway import auth_keys
from gateway.dev_env import start_dev_gateway

DATA = b"Quarterly report: revenue up 12%.\n" * 5000     # ~170 KB, several chunks
SECRET = b"payroll: alice=100k, bob=95k\n"

# The gateway logs every refused tampered file; keep test output clean.
logging.getLogger("gateway").setLevel(logging.CRITICAL)


class GatewayIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        # 2048-bit RSA keeps the suite fast; uploads_per_min raised so the
        # rate limiter does not interfere with tests that are not about it.
        self.gw = start_dev_gateway(self.tmp, rsa_bits=2048, uploads_per_min=50)
        self.c = self.gw.client

    def tearDown(self):
        self.gw.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stored(self, name, sub="normal") -> Path:
        return Path(self.tmp) / "storage" / sub / (name + ".sftg")

    def login_2fa(self):
        r = self.c.login(self.gw.username, self.gw.password)
        self.assertEqual(r.status, 200)
        j = r.json()
        return j["challenge_id"], self.c.answer_challenge(self.gw.keyfile_secret, j["challenge"])

    # ---------- the happy path ----------
    def test_upload_download_round_trip(self):
        r = self.c.upload(self.gw.upload_key, "report.txt", DATA)
        self.assertEqual(r.status, 201)
        self.assertEqual(r.json()["sha256"], hashlib.sha256(DATA).hexdigest())
        d = self.c.download(self.gw.download_key, "report.txt")
        self.assertEqual(d.status, 200)
        self.assertEqual(d.body, DATA)
        self.assertEqual(d.headers["x-content-sha256"], hashlib.sha256(DATA).hexdigest())

    def test_stored_only_as_ciphertext(self):
        self.c.upload(self.gw.upload_key, "report.txt", DATA)
        blob = self.stored("report.txt").read_bytes()
        self.assertTrue(blob.startswith(b"SFTG2"))
        self.assertNotIn(b"Quarterly report", blob)
        self.assertFalse((Path(self.tmp) / "storage" / "normal" / "report.txt").exists())

    def test_stored_file_is_signed_by_gateway_and_decrypts_with_storage_key(self):
        self.c.upload(self.gw.upload_key, "report.txt", DATA)
        st = self.gw.state.storage
        out = Path(self.tmp) / "plain.txt"
        got = SecureFileTransfer().decrypt_transfer_file(
            str(self.stored("report.txt")), str(out), st.storage_key,
            sender_public_key=st.signing_key.public_key())
        self.assertEqual(out.read_bytes(), DATA)
        self.assertIsNotNone(got.verified_sender_key_sha256)

    def test_receipt_verifies_for_what_was_sent(self):
        r = self.c.upload(self.gw.upload_key, "report.txt", DATA).json()
        key = self.c.fetch_receipt_key()
        body = self.c.check_receipt(r, DATA, key)
        self.assertEqual(body["file_sha256"], hashlib.sha256(DATA).hexdigest())
        self.assertEqual(body["receiver_id"], "storage-01")

    def test_receipt_rejected_for_other_content_or_key(self):
        r = self.c.upload(self.gw.upload_key, "report.txt", DATA).json()
        key = self.c.fetch_receipt_key()
        with self.assertRaises(ReceiptError):
            self.c.check_receipt(r, DATA + b"x", key)          # not what we sent
        with self.assertRaises(ReceiptError):
            self.c.check_receipt(r, DATA, rsa_keys.generate_rsa_keypair(2048).public_key())
        r["receipt"]["receipt"]["file_size"] += 1               # edited receipt
        with self.assertRaises(ReceiptError):
            self.c.check_receipt(r, DATA, key)

    def test_empty_file_not_accepted(self):
        # Sam's _read_body refuses Content-Length: 0 (kept as is).
        self.assertEqual(self.c.upload(self.gw.upload_key, "e.txt", b"").status, 400)

    # ---------- tampering at rest ----------
    def test_tampered_ciphertext_is_refused(self):
        self.c.upload(self.gw.upload_key, "report.txt", DATA)
        p = self.stored("report.txt")
        blob = bytearray(p.read_bytes())
        blob[-100] ^= 0x01                                      # flip one bit
        p.write_bytes(bytes(blob))
        d = self.c.download(self.gw.download_key, "report.txt")
        self.assertEqual(d.status, 500)
        self.assertNotIn(b"Quarterly", d.body)

    def test_truncated_container_is_refused(self):
        self.c.upload(self.gw.upload_key, "report.txt", DATA)
        p = self.stored("report.txt")
        p.write_bytes(p.read_bytes()[:-50])
        self.assertEqual(self.c.download(self.gw.download_key, "report.txt").status, 500)

    def test_swapped_containers_are_refused(self):
        self.c.upload(self.gw.upload_key, "a.txt", b"AAAA")
        self.c.upload(self.gw.upload_key, "b.txt", b"BBBB")
        shutil.copy(self.stored("a.txt"), self.stored("b.txt"))
        d = self.c.download(self.gw.download_key, "b.txt")
        self.assertEqual(d.status, 500)
        self.assertNotEqual(d.body, b"AAAA")

    def test_container_not_signed_by_gateway_is_refused(self):
        # Attacker with disk access encrypts to the PUBLIC storage key
        # (it is served at /api/v1/keys/receipt) but lacks the signing key.
        st = self.gw.state.storage
        evil = Path(self.tmp) / "evil.txt"
        evil.write_bytes(b"malware")
        SecureFileTransfer().encrypt_transfer_file(
            str(evil), str(self.stored("evil.txt")), st.storage_key.public_key(),
            sender_private_key=rsa_keys.generate_rsa_keypair(2048))
        self.assertEqual(self.c.download(self.gw.download_key, "evil.txt").status, 500)

    # ---------- sensitive files + 2FA ----------
    def test_sensitive_download_needs_second_factor(self):
        self.assertEqual(self.c.upload(self.gw.upload_key, "payroll.csv", SECRET,
                                       sensitive=True).status, 201)
        self.assertTrue(self.stored("payroll.csv", "sensitive").exists())
        self.assertEqual(self.c.download(self.gw.download_key, "payroll.csv").status, 401)
        cid, resp = self.login_2fa()
        d = self.c.download(self.gw.download_key, "payroll.csv", cid, resp)
        self.assertEqual(d.status, 200)
        self.assertEqual(d.body, SECRET)

    def test_challenge_is_single_use_and_wrong_answer_fails(self):
        self.c.upload(self.gw.upload_key, "payroll.csv", SECRET, sensitive=True)
        cid, resp = self.login_2fa()
        self.assertEqual(self.c.download(self.gw.download_key, "payroll.csv", cid, resp).status, 200)
        self.assertEqual(self.c.download(self.gw.download_key, "payroll.csv", cid, resp).status, 401)
        cid2, _ = self.login_2fa()
        self.assertEqual(self.c.download(self.gw.download_key, "payroll.csv", cid2, "00" * 32).status, 401)

    def test_wrong_password_gets_no_challenge(self):
        self.assertEqual(self.c.login(self.gw.username, "wrong").status, 401)

    def test_sensitive_file_not_decrypted_before_2fa(self):
        self.c.upload(self.gw.upload_key, "payroll.csv", SECRET, sensitive=True)
        calls = []
        st = self.gw.state.storage
        original = st._decrypt
        st._decrypt = lambda *a: (calls.append(a), original(*a))[1]
        self.assertEqual(self.c.download(self.gw.download_key, "payroll.csv").status, 401)
        self.assertEqual(calls, [])

    def test_reupload_keeps_one_copy(self):
        self.c.upload(self.gw.upload_key, "x.txt", b"old secret", sensitive=True)
        self.c.upload(self.gw.upload_key, "x.txt", b"new public")
        self.assertFalse(self.stored("x.txt", "sensitive").exists())
        self.assertEqual(self.c.download(self.gw.download_key, "x.txt").body, b"new public")

    # ---------- API keys, input checks (Sam's code, now reachable) ----------
    def test_api_key_checks(self):
        self.assertEqual(self.c.upload("garbage", "a.txt", b"x").status, 401)
        self.assertEqual(self.c.upload(self.gw.download_key, "a.txt", b"x").status, 403)
        tampered = self.gw.upload_key[:-1] + ("0" if self.gw.upload_key[-1] != "0" else "1")
        self.assertEqual(self.c.upload(tampered, "a.txt", b"x").status, 401)

    def test_revoked_key_is_refused(self):
        claims = self.gw.state.keys.verify(self.gw.upload_key)
        self.gw.state.keys.revoke(claims.key_id)
        self.assertEqual(self.c.upload(self.gw.upload_key, "a.txt", b"x").status, 401)

    def test_file_size_limit_from_key(self):
        small = self.gw.state.keys.issue({auth_keys.UPLOAD}, max_file_size=10, ttl_seconds=60)
        self.assertEqual(self.c.upload(small, "a.txt", b"x" * 11).status, 413)
        self.assertEqual(self.c.upload(small, "a.txt", b"x" * 10).status, 201)

    def test_bad_names_rejected(self):
        for name in ("../etc/passwd", "a/b", ".hidden", ""):
            self.assertEqual(self.c.upload(self.gw.upload_key, name, b"x").status, 400, name)
        self.assertEqual(self.c.download(self.gw.download_key, "../secrets").status, 400)
        self.assertEqual(self.c.download(self.gw.download_key, "missing.txt").status, 404)

    def test_responses_never_reveal_paths(self):
        r = self.c.upload(self.gw.upload_key, "a.txt", b"x")
        self.assertNotIn(self.tmp.encode(), r.body)
        self.assertNotIn(b"storage", r.body.replace(b"storage-01", b""))


class AuthKeysFixTest(unittest.TestCase):
    """The names gateway_server.py imports now exist and revoke() works."""

    def test_names_and_aliases(self):
        self.assertEqual(auth_keys.UPLOAD, "upload")
        self.assertEqual(auth_keys.DOWNLOAD, "download")
        self.assertIs(auth_keys.KeyManager, auth_keys.ApiKeyManager)
        self.assertIs(auth_keys.InvalidKey, auth_keys.ApiKeyError)

    def test_revoke_persists(self):
        tmp = tempfile.mkdtemp()
        try:
            f = Path(tmp) / "revoked.json"
            m = auth_keys.ApiKeyManager(b"k" * 32, revocation_file=f)
            key = m.issue({"upload"}, 100, 60)
            m.revoke(m.verify(key).key_id)
            m2 = auth_keys.ApiKeyManager(b"k" * 32, revocation_file=f)
            with self.assertRaises(auth_keys.ApiKeyError) as cm:
                m2.verify(key)
            self.assertEqual(cm.exception.code, "revoked")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
