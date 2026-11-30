
import http.client
import json
import logging
import shutil
import ssl
import tempfile
import unittest
import warnings

from gateway.dev_env import start_dev_gateway
from gateway.rate_limiter import FailureLockout, RateLimiter
from gateway.two_factor import TwoFactor, UserStore, compute_response

logging.getLogger("gateway").setLevel(logging.CRITICAL)


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TestRateLimiterUnit(unittest.TestCase):
    def test_retry_after_counts_down(self):
        c = FakeClock(); rl = RateLimiter(2, 60, c)
        rl.check("a"); c.t = 10; rl.check("a"); c.t = 20
        ok, retry = rl.check("a")
        self.assertFalse(ok)
        self.assertEqual(retry, 40)          # oldest hit (t=0) expires at t=60

    def test_window_slides_not_resets(self):
        """A sliding window: hits at t=0..4 free up one at a time."""
        c = FakeClock(); rl = RateLimiter(5, 60, c)
        for i in range(5):
            c.t = i; rl.check("a")
        c.t = 60.5
        self.assertTrue(rl.check("a")[0])    # t=0 hit aged out
        self.assertFalse(rl.check("a")[0])   # t=1 hit still counts

    def test_refused_requests_do_not_extend_ban(self):
        c = FakeClock(); rl = RateLimiter(1, 60, c)
        rl.check("a")
        for t in range(1, 60):
            c.t = t; rl.check("a")           # hammering while blocked
        c.t = 60
        self.assertTrue(rl.check("a")[0])

    def test_memory_is_bounded(self):
        """Many one-off identifiers (spoofed keys / IPs) are swept later."""
        c = FakeClock(); rl = RateLimiter(5, 60, c)
        for i in range(10_000):
            rl.check(f"ip:10.0.{i // 256}.{i % 256}")
        self.assertEqual(rl.tracked(), 10_000)
        c.t = 61
        rl.check("ip:127.0.0.1")
        self.assertEqual(rl.tracked(), 1)

    def test_lockout_expires_and_is_per_identifier(self):
        c = FakeClock(); lo = FailureLockout(5, 60, c)
        for _ in range(5):
            lo.record_failure("ip:1.1.1.1")
        self.assertTrue(lo.is_locked("ip:1.1.1.1"))
        self.assertFalse(lo.is_locked("ip:2.2.2.2"))
        c.t = 60
        self.assertFalse(lo.is_locked("ip:1.1.1.1"))


class TestTwoFactorUnit(unittest.TestCase):
    def setUp(self):
        self.users = UserStore()
        self.users.add_user("elhanan", "pw123", b"K" * 32)
        self.tf = TwoFactor(self.users, 30, FakeClock())

    def test_password_stored_salted_not_plain(self):
        rec = self.users._users["elhanan"]
        self.assertNotIn("pw123", json.dumps(rec))
        other = UserStore(); other.add_user("elhanan", "pw123", b"K" * 32)
        self.assertNotEqual(rec["hash"], other._users["elhanan"]["hash"])  # random salt

    def test_challenges_are_unique(self):
        seen = {self.tf.begin("elhanan", "pw123")[1] for _ in range(50)}
        self.assertEqual(len(seen), 50)

    def test_wrong_answer_burns_the_challenge(self):
        cid, ch = self.tf.begin("elhanan", "pw123")
        self.assertIsNone(self.tf.finish(cid, "00" * 32))
        good = compute_response(b"K" * 32, bytes.fromhex(ch))
        self.assertIsNone(self.tf.finish(cid, good))  # no second guess

    def test_unknown_challenge_id(self):
        self.assertIsNone(self.tf.finish("does-not-exist", "00"))


class TestGatewayThrottling(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = start_dev_gateway(self.tmp, rsa_bits=2048)
        self.c = self.gw.client

    def tearDown(self):
        self.gw.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_upload_limit_is_five_per_minute_with_retry_after(self):
        rs = [self.c.upload(self.gw.upload_key, f"f{i}.txt", b"x") for i in range(6)]
        self.assertEqual([r.status for r in rs], [201] * 5 + [429])
        self.assertGreater(int(rs[-1].headers["retry-after"]), 0)

    def test_download_limit_applies_per_ip_across_keys(self):
        """Rotating API keys must not bypass the per-IP download limit."""
        self.c.upload(self.gw.upload_key, "a.txt", b"x")
        limit = self.gw.state.cfg.downloads_per_min
        keys = [self.gw.state.keys.issue({"download"}, 1000, 60) for _ in range(limit + 1)]
        codes = [self.c.download(k, "a.txt").status for k in keys]
        self.assertEqual(codes[:limit], [200] * limit)
        self.assertEqual(codes[limit], 429)

    def test_password_guessing_locks_out(self):
        codes = [self.c.login(self.gw.username, f"guess{i}").status for i in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        # even the right password is refused while locked out
        self.assertEqual(self.c.login(self.gw.username, self.gw.password).status, 429)

    def test_2fa_response_guessing_locks_out(self):
        self.c.upload(self.gw.upload_key, "s.bin", b"secret", sensitive=True)
        for _ in range(5):
            cid = self.c.login(self.gw.username, self.gw.password).json()["challenge_id"]
            self.assertEqual(self.c.download(self.gw.download_key, "s.bin", cid, "00" * 32).status, 401)
        self.assertEqual(self.c.download(self.gw.download_key, "s.bin").status, 429)

    def test_malformed_challenge_requests(self):
        for body in (b"not json", b"[]", b'{"username": 1, "password": "x"}',
                     b'{"username": "a"}', json.dumps({"username": "u" * 65, "password": "x"}).encode()):
            with self.subTest(body=body):
                r = self.c._request("POST", "/api/v1/auth/challenge", body,
                                    {"Content-Type": "application/json"})
                self.assertEqual(r.status, 400)

    def test_tls_1_1_refused_and_plain_http_fails(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        except (ValueError, AttributeError):
            self.skipTest("this OpenSSL build cannot offer TLS 1.1")
        conn = http.client.HTTPSConnection("localhost", self.c.port, context=ctx, timeout=5)
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            conn.request("GET", "/api/v1/keys/receipt")
            conn.getresponse()
        plain = http.client.HTTPConnection("localhost", self.c.port, timeout=5)
        with self.assertRaises((http.client.HTTPException, ConnectionError, OSError)):
            plain.request("GET", "/api/v1/keys/receipt")
            plain.getresponse()

    def test_untrusted_certificate_is_rejected_by_client(self):
        ctx = ssl.create_default_context()   # system CAs only, not our cert
        conn = http.client.HTTPSConnection("localhost", self.c.port, context=ctx, timeout=5)
        with self.assertRaises(ssl.SSLCertVerificationError):
            conn.request("GET", "/api/v1/keys/receipt")


if __name__ == "__main__":
    unittest.main()
