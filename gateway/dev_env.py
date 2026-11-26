"""Start a complete gateway in a temporary folder (for the demo and tests).

Everything lives under one temp directory, so running the demo never
touches the real secrets/ or storage_data/ folders:

    <tmp>/secrets/   server_secret.key, users.json, storage_rsa.pem, ...
    <tmp>/storage/   normal/*.sftg, sensitive/*.sftg   (ciphertext only)
    <tmp>/tls/       throw-away self-signed cert + key

Added by Person A at integration (2026-11-26).
"""
import secrets
import threading
from dataclasses import dataclass, replace
from pathlib import Path

from crypto_pipeline import rsa_keys
from gateway.auth_keys import DOWNLOAD, UPLOAD
from gateway.client import GatewayClient
from gateway.dev_tls import make_self_signed_cert
from gateway.gateway_server import GatewayConfig, GatewayServer, build_state
from gateway.secure_storage import load_or_create_private_key


@dataclass
class DevGateway:
    server: GatewayServer
    thread: threading.Thread
    client: GatewayClient
    root: Path
    username: str
    password: str
    keyfile_secret: bytes          # the user's 2FA "key file" (client side)
    upload_key: str                # API key with upload + download
    download_key: str              # API key with download only

    @property
    def state(self):
        return self.server.state

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def start_dev_gateway(root, rsa_bits: int = rsa_keys.DEFAULT_RSA_BITS, **cfg_overrides) -> DevGateway:
    root = Path(root)
    (root / "tls").mkdir(parents=True, exist_ok=True)
    cert, key = root / "tls" / "cert.pem", root / "tls" / "key.pem"
    make_self_signed_cert(cert, key)

    cfg = GatewayConfig(port=0,                         # 0 = any free port
                        certfile=str(cert), keyfile=str(key),
                        secrets_dir=str(root / "secrets"),
                        storage_dir=str(root / "storage"))
    cfg = replace(cfg, **cfg_overrides)
    if rsa_bits != rsa_keys.DEFAULT_RSA_BITS:
        # Tests use smaller keys for speed: pre-create the key files so
        # build_state() loads them through exactly the normal code path.
        for fname in ("storage_rsa.pem", "gateway_signing_rsa.pem"):
            load_or_create_private_key(root / "secrets" / fname, bits=rsa_bits)
    state = build_state(cfg)

    # One demo user: password (factor 1) + key-file secret (factor 2).
    username, password = "alice", "correct horse battery staple"
    keyfile_secret = secrets.token_bytes(32)
    state.twofa.users.add_user(username, password, keyfile_secret)

    upload_key = state.keys.issue({UPLOAD, DOWNLOAD}, max_file_size=5 * 1024 * 1024,
                                  ttl_seconds=3600)
    download_key = state.keys.issue({DOWNLOAD}, max_file_size=5 * 1024 * 1024,
                                    ttl_seconds=3600)

    server = GatewayServer(cfg, state)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = GatewayClient("localhost", port, cafile=str(cert))
    return DevGateway(server, thread, client, root, username, password,
                      keyfile_secret, upload_key, download_key)
