import http.client
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from gateway.gateway_server import GatewayConfig, GatewayServer, build_state
from gateway.rate_limiter import FailureLockout, RateLimiter
from gateway.two_factor import TwoFactor, UserStore, compute_response


class FakeClock:
    def __init__(self): self.t = 0.0
    def __call__(self): return self.t


class TestLimiter(unittest.TestCase):
    def test_sliding_window(self):
        c = FakeClock(); rl = RateLimiter(5, 60, c)
        self.assertTrue(all(rl.check("a")[0] for _ in range(5)))
        ok, retry = rl.check("a")
        self.assertFalse(ok); self.assertEqual(retry, 60)
        self.assertTrue(rl.check("b")[0])          # independent identifiers
        c.t = 61; self.assertTrue(rl.check("a")[0])

    def test_lockout(self):
        c = FakeClock(); lo = FailureLockout(3, 60, c)
        for _ in range(3): lo.record_failure("x")
        self.assertTrue(lo.is_locked("x")); c.t = 61
        self.assertFalse(lo.is_locked("x"))


class Test2FA(unittest.TestCase):
    def setUp(self):
        self.c = FakeClock(); self.users = UserStore()
        self.users.add_user("elhanan", "pw123", b"K" * 32)
        self.tf = TwoFactor(self.users, 30, self.c)

    def test_full_flow_and_single_use(self):
        cid, ch = self.tf.begin("elhanan", "pw123")
        resp = compute_response(b"K" * 32, bytes.fromhex(ch))
        self.assertEqual(self.tf.finish(cid, resp), "elhanan")
        self.assertIsNone(self.tf.finish(cid, resp))  # replay fails

    def test_bad_password_wrong_key_expiry(self):
        self.assertIsNone(self.tf.begin("elhanan", "nope"))
        self.assertIsNone(self.tf.begin("ghost", "pw123"))
        cid, ch = self.tf.begin("elhanan", "pw123")
        self.assertIsNone(self.tf.finish(cid, compute_response(b"X" * 32, bytes.fromhex(ch))))
        cid, ch = self.tf.begin("elhanan", "pw123"); self.c.t = 31
        self.assertIsNone(self.tf.finish(cid, compute_response(b"K" * 32, bytes.fromhex(ch))))


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", cls.tmp / "key.pem", "-out", cls.tmp / "cert.pem",
                        "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True)
        cfg = GatewayConfig(port=0, certfile=str(cls.tmp / "cert.pem"),
                            keyfile=str(cls.tmp / "key.pem"),
                            secrets_dir=str(cls.tmp / "sec"), storage_dir=str(cls.tmp / "st"),
                            max_body=5000)
        cls.state = build_state(cfg)
        cls.state.twofa.users.add_user("elhanan", "pw123", b"K" * 32)
        cls.server = GatewayServer(cfg, cls.state)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.ctx = ssl.create_default_context(cafile=str(cls.tmp / "cert.pem"))
        cls.km = cls.state.keys

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); shutil.rmtree(cls.tmp)

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=5)
        c.request(method, path, body, headers or {})
        r = c.getresponse(); data = r.read(); c.close()
        return r.status, data

    def setUp(self):  # fresh limiters/lockout per test
        s = self.state
        for lim in (s.ip_limiter, s.upload_limiter, s.download_limiter):
            lim._hits.clear()
        s.lockout._fails.clear()

    def test_upload_download_normal(self):
        k = self.km.issue(["upload", "download"], 5000, 60)
        st, body = self.req("POST", "/api/v1/files/upload", b"hello",
                            {"X-API-Key": k, "X-File-Name": "a.txt"})
        self.assertEqual(st, 201)
        self.assertNotIn(str(self.tmp).encode(), body)  # topology hidden
        st, body = self.req("GET", "/api/v1/files/download?name=a.txt", headers={"X-API-Key": k})
        self.assertEqual((st, body), (200, b"hello"))

    def test_auth_scope_size_name_checks(self):
        up = self.km.issue(["upload"], 10, 60)
        self.assertEqual(self.req("POST", "/api/v1/files/upload", b"x", {"X-File-Name": "a"})[0], 401)
        self.assertEqual(self.req("GET", "/api/v1/files/download?name=a", headers={"X-API-Key": up})[0], 403)
        self.assertEqual(self.req("POST", "/api/v1/files/upload", b"x" * 11,
                                  {"X-API-Key": up, "X-File-Name": "a"})[0], 413)
        for bad in ["../evil", "..", "a/b", ".hidden"]:
            self.assertEqual(self.req("POST", "/api/v1/files/upload", b"x",
                                      {"X-API-Key": up, "X-File-Name": bad})[0], 400)
        self.assertEqual(self.req("PUT", "/api/v1/files/upload")[0], 405)

    def test_upload_rate_limit(self):
        k = self.km.issue(["upload"], 100, 60)
        codes = [self.req("POST", "/api/v1/files/upload", b"x",
                          {"X-API-Key": k, "X-File-Name": f"f{i}"})[0] for i in range(7)]
        self.assertEqual(codes, [201] * 5 + [429] * 2)

    def test_brute_force_lockout(self):
        codes = [self.req("GET", "/api/v1/files/download?name=a", headers={"X-API-Key": "bad"})[0]
                 for _ in range(7)]
        self.assertEqual(codes, [401] * 5 + [429] * 2)

    def test_sensitive_requires_2fa(self):
        k = self.km.issue(["upload", "download"], 5000, 60)
        self.req("POST", "/api/v1/files/upload", b"secret!",
                 {"X-API-Key": k, "X-File-Name": "s.bin", "X-Sensitive": "true"})
        url, h = "/api/v1/files/download?name=s.bin", {"X-API-Key": k}
        self.assertEqual(self.req("GET", url, headers=h)[0], 401)  # no 2nd factor
        st, body = self.req("POST", "/api/v1/auth/challenge",
                            json.dumps({"username": "elhanan", "password": "pw123"}).encode())
        self.assertEqual(st, 200); ch = json.loads(body)
        h.update({"X-Challenge-Id": ch["challenge_id"],
                  "X-Challenge-Response": compute_response(b"K" * 32, bytes.fromhex(ch["challenge"]))})
        self.assertEqual(self.req("GET", url, headers=h), (200, b"secret!"))
        self.assertEqual(self.req("GET", url, headers=h)[0], 401)  # replay blocked

    def test_bad_password(self):
        st, _ = self.req("POST", "/api/v1/auth/challenge",
                         json.dumps({"username": "elhanan", "password": "wrong"}).encode())
        self.assertEqual(st, 401)


if __name__ == "__main__":
    unittest.main()
