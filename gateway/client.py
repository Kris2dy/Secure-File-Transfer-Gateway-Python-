"""Minimal HTTPS client for the gateway, used by the end-to-end demo and
the integration tests (and usable from the command line of a teammate).

Security choices on the CLIENT side:
  * TLS with certificate checking ON. The client trusts only the CA file
    it is given (for the dev setup: the gateway's own self-signed cert).
  * The 2FA key-file secret never leaves the client: only the HMAC
    response to the one-time challenge is sent (see two_factor.py).
  * Delivery receipts are checked with rsa_keys.verify_delivery_receipt
    against the SHA-256 the client computed ITSELF before uploading.

Added by Person A at integration (2026-11-26).
"""
import hashlib
import http.client
import json
import ssl
from dataclasses import dataclass
from urllib.parse import urlencode

from crypto_pipeline import rsa_keys
from gateway.secure_storage import RECEIVER_ID
from gateway.two_factor import compute_response


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body)


class GatewayClient:
    def __init__(self, host: str, port: int, cafile: str):
        self.host, self.port = host, port
        self.ctx = ssl.create_default_context(cafile=cafile)   # verifies cert + hostname
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def _request(self, method, path, body=None, headers=None) -> Response:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            r = conn.getresponse()
            return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
        finally:
            conn.close()

    # ---- factor 1: password -> one-time challenge ----
    def login(self, username: str, password: str) -> Response:
        body = json.dumps({"username": username, "password": password}).encode()
        return self._request("POST", "/api/v1/auth/challenge", body,
                             {"Content-Type": "application/json"})

    @staticmethod
    def answer_challenge(keyfile_secret: bytes, challenge_hex: str) -> str:
        """Factor 2: HMAC-SHA256(key-file secret, challenge), computed locally."""
        return compute_response(keyfile_secret, bytes.fromhex(challenge_hex))

    # ---- files ----
    def upload(self, api_key: str, name: str, data: bytes, sensitive=False) -> Response:
        headers = {"X-API-Key": api_key, "X-File-Name": name,
                   "Content-Type": "application/octet-stream"}
        if sensitive:
            headers["X-Sensitive"] = "true"
        return self._request("POST", "/api/v1/files/upload", data, headers)

    def download(self, api_key: str, name: str, challenge_id=None, response=None) -> Response:
        headers = {"X-API-Key": api_key}
        if challenge_id is not None:
            headers["X-Challenge-Id"] = challenge_id
            headers["X-Challenge-Response"] = response
        return self._request("GET", "/api/v1/files/download?" + urlencode({"name": name}),
                             headers=headers)

    # ---- receipts ----
    def fetch_receipt_key(self):
        r = self._request("GET", "/api/v1/keys/receipt")
        if r.status != 200:
            raise RuntimeError(f"could not fetch receipt key: {r.status}")
        return rsa_keys.load_public_key(r.body)

    @staticmethod
    def check_receipt(upload_json: dict, sent_data: bytes, receipt_key) -> dict:
        """Verify the storage server's signed receipt for what WE sent.

        The SHA-256 is our own, computed from the bytes we uploaded, so a
        receipt for any other content fails. The transfer id comes from the
        same response (the gateway picks it), so it binds the receipt to
        this upload for later look-ups rather than proving anything alone.
        """
        return rsa_keys.verify_delivery_receipt(
            upload_json["receipt"], receipt_key,
            expected_transfer_id=upload_json["transfer_id"],
            expected_sha256=hashlib.sha256(sent_data).hexdigest(),
            expected_receiver_id=RECEIVER_ID)
