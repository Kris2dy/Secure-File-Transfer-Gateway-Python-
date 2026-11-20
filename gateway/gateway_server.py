"""TLS API gateway. Clients only ever talk to these endpoints:

  POST /api/v1/auth/challenge   {"username","password"} -> {"challenge_id","challenge"}
  POST /api/v1/files/upload     headers: X-API-Key, X-File-Name, [X-Sensitive: true]
  GET  /api/v1/files/download?name=...   headers: X-API-Key
                                (+ X-Challenge-Id, X-Challenge-Response if sensitive)

Single-threaded on purpose (see risk plan). The storage backend is hidden:
no response ever contains a filesystem path.
"""
import hashlib
import json
import logging
import math
import re
import ssl
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from gateway.auth_keys import DOWNLOAD, UPLOAD, InvalidKey, KeyManager, load_or_create_secret
from gateway.rate_limiter import FailureLockout, RateLimiter
from gateway.two_factor import TwoFactor, UserStore

log = logging.getLogger("gateway")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # blocks ../ and slashes
JSON_LIMIT = 1024


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8443
    certfile: str = "cert.pem"
    keyfile: str = "secrets/key.pem"
    secrets_dir: str = "secrets"
    storage_dir: str = "storage_data"
    max_body: int = 10 * 1024 * 1024
    uploads_per_min: int = 5
    downloads_per_min: int = 30
    requests_per_min: int = 120


class LocalStorage:
    """Stand-in storage module. Integration point: call Shania's
    encrypt function on `data` before writing, decrypt after reading."""

    def __init__(self, root):
        self.root = Path(root)
        for sub in ("normal", "sensitive"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)

    def save(self, name: str, data: bytes, sensitive: bool) -> None:
        (self.root / ("sensitive" if sensitive else "normal") / name).write_bytes(data)

    def find(self, name: str):
        for sub in ("sensitive", "normal"):
            p = self.root / sub / name
            if p.is_file():
                return p.read_bytes(), sub == "sensitive"
        return None


@dataclass
class GatewayState:
    cfg: GatewayConfig
    keys: KeyManager
    twofa: TwoFactor
    storage: LocalStorage
    ip_limiter: RateLimiter
    upload_limiter: RateLimiter
    download_limiter: RateLimiter
    lockout: FailureLockout = field(default_factory=FailureLockout)


def build_state(cfg: GatewayConfig) -> GatewayState:
    sd = Path(cfg.secrets_dir)
    return GatewayState(
        cfg=cfg,
        keys=KeyManager(load_or_create_secret(sd / "server_secret.key")),
        twofa=TwoFactor(UserStore(sd / "users.json")),
        storage=LocalStorage(cfg.storage_dir),
        ip_limiter=RateLimiter(cfg.requests_per_min, 60),
        upload_limiter=RateLimiter(cfg.uploads_per_min, 60),
        download_limiter=RateLimiter(cfg.downloads_per_min, 60),
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "SFG"
    sys_version = ""
    timeout = 10  # drop slow/stalled clients

    @property
    def st(self) -> GatewayState:
        return self.server.state

    @property
    def ip(self) -> str:
        return self.client_address[0]

    def log_message(self, fmt, *args):
        log.info("%s %s", self.ip, fmt % args)

    # ---------- helpers ----------
    def _send(self, status, body: bytes, ctype="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, obj, extra=None):
        self._send(status, json.dumps(obj).encode(), extra=extra)

    def _throttle(self, limiter, ident) -> bool:
        ok, retry = limiter.check(ident)
        if not ok:
            self._json(429, {"error": "rate limit exceeded"},
                       {"Retry-After": str(math.ceil(retry))})
        return ok

    def _authenticate(self, scope):
        if self.st.lockout.is_locked(f"ip:{self.ip}"):
            self._json(429, {"error": "too many failed attempts"}, {"Retry-After": "60"})
            return None
        token = self.headers.get("X-API-Key", "")
        try:
            info = self.st.keys.verify(token)
        except InvalidKey:
            self.st.lockout.record_failure(f"ip:{self.ip}")
            self._json(401, {"error": "invalid API key"})
            return None
        if scope not in info.scopes:
            self._json(403, {"error": "key lacks required permission"})
            return None
        return info

    def _read_body(self, limit):
        raw = self.headers.get("Content-Length")
        if raw is None:
            self._json(411, {"error": "Content-Length required"})
            return None
        if not raw.isdigit() or int(raw) == 0:
            self._json(400, {"error": "bad Content-Length"})
            return None
        length = int(raw)
        if length > limit:  # checked BEFORE reading any bytes
            self._json(413, {"error": "payload too large"})
            return None
        data = self.rfile.read(length)
        if len(data) != length:
            self._json(400, {"error": "incomplete body"})
            return None
        return data

    # ---------- routing ----------
    def do_POST(self):
        path = urlsplit(self.path).path
        if not self._throttle(self.st.ip_limiter, f"ip:{self.ip}"):
            return
        if path == "/api/v1/files/upload":
            self._upload()
        elif path == "/api/v1/auth/challenge":
            self._challenge()
        else:
            self._json(404, {"error": "not found"})

    def do_GET(self):
        url = urlsplit(self.path)
        if not self._throttle(self.st.ip_limiter, f"ip:{self.ip}"):
            return
        if url.path == "/api/v1/files/download":
            self._download(parse_qs(url.query))
        else:
            self._json(404, {"error": "not found"})

    def do_PUT(self):
        self._json(405, {"error": "method not allowed"})

    do_DELETE = do_PATCH = do_PUT

    # ---------- endpoints ----------
    def _challenge(self):
        if self.st.lockout.is_locked(f"ip:{self.ip}"):
            return self._json(429, {"error": "too many failed attempts"}, {"Retry-After": "60"})
        body = self._read_body(JSON_LIMIT)
        if body is None:
            return
        try:
            req = json.loads(body)
            user, pw = req["username"], req["password"]
            assert isinstance(user, str) and isinstance(pw, str)
        except Exception:
            return self._json(400, {"error": "expected JSON with username and password"})
        result = self.st.twofa.begin(user, pw)
        if result is None:
            self.st.lockout.record_failure(f"ip:{self.ip}")
            return self._json(401, {"error": "authentication failed"})
        cid, challenge = result
        self._json(200, {"challenge_id": cid, "challenge": challenge, "expires_in": 30})

    def _upload(self):
        info = self._authenticate(UPLOAD)
        if not info:
            return
        if not (self._throttle(self.st.upload_limiter, f"key:{info.key_id}")
                and self._throttle(self.st.upload_limiter, f"ip:{self.ip}")):
            return
        name = self.headers.get("X-File-Name", "")
        if not NAME_RE.match(name):
            return self._json(400, {"error": "invalid X-File-Name"})
        data = self._read_body(min(self.st.cfg.max_body, info.max_size))
        if data is None:
            return
        sensitive = self.headers.get("X-Sensitive", "").lower() == "true"
        self.st.storage.save(name, data, sensitive)  # <- forward to storage module
        self._json(201, {"status": "stored", "name": name, "size": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()})

    def _download(self, query):
        info = self._authenticate(DOWNLOAD)
        if not info:
            return
        if not (self._throttle(self.st.download_limiter, f"key:{info.key_id}")):
            return
        name = (query.get("name") or [""])[0]
        if not NAME_RE.match(name):
            return self._json(400, {"error": "invalid name"})
        found = self.st.storage.find(name)
        if found is None:
            return self._json(404, {"error": "file not found"})
        data, sensitive = found
        if sensitive:
            cid = self.headers.get("X-Challenge-Id", "")
            resp = self.headers.get("X-Challenge-Response", "")
            if self.st.twofa.finish(cid, resp) is None:
                self.st.lockout.record_failure(f"ip:{self.ip}")
                return self._json(401, {"error": "second factor required or failed"})
        self._send(200, data, "application/octet-stream",
                   {"X-Content-SHA256": hashlib.sha256(data).hexdigest()})


class GatewayServer(HTTPServer):
    def __init__(self, cfg: GatewayConfig, state: GatewayState):
        super().__init__((cfg.host, cfg.port), Handler)
        self.state = state
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg.certfile, cfg.keyfile)
        self.socket = ctx.wrap_socket(self.socket, server_side=True)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    cfg = GatewayConfig()
    server = GatewayServer(cfg, build_state(cfg))
    log.info("Gateway listening on https://%s:%d", cfg.host, cfg.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
