# Person A: Cryptographic Pipeline, built on AES-Encryption-Classes

This version builds on an open-source base:
**[AES-Encryption-Classes](https://github.com/tasos-py/AES-Encryption-Classes)**
by Tasos M Adamopoulos (MIT). The upstream class is kept unmodified in
`third_party/`, and all Person A features are added in a subclass,
`crypto_pipeline/secure_transfer.py`. The upstream class lives at the repo root in
`third_party/tasos_aes_encryption/`. See `ATTRIBUTION.md` for exactly
what came from upstream and what the team wrote.

| Brief task | Where |
|---|---|
| AES-CBC encryption with IV handling | upstream `_cipher` / `_random_bytes`, used and hardened in `secure_transfer.py` |
| PKCS#7 padding / unpadding | `crypto_pipeline/padding.py` |
| Per-chunk HMAC tags + whole-file SHA-256 | `crypto_pipeline/integrity.py`, used in `secure_transfer.py` |
| RSA key wrapping + signed delivery receipts | `crypto_pipeline/rsa_keys.py`, used in `secure_transfer.py` |

## Setup and run

```bash
# run everything from the repo root (secure-file-gateway/)
pip install -r requirements.txt                 # Python 3.10+
python -m unittest discover -s tests -t . -v    # 53 crypto tests (+ gateway tests)
python -m crypto_pipeline.demo                  # narrated demo for the video
```

## How Person B's gateway uses it

```python
from crypto_pipeline import rsa_keys
from crypto_pipeline.secure_transfer import SecureFileTransfer

storage_key = rsa_keys.generate_rsa_keypair()            # storage side
client_key = rsa_keys.generate_rsa_keypair()             # client signing key

# Client (upload): encrypt for the storage server's public key, sign the header
info = SecureFileTransfer().encrypt_transfer_file(
    "report.pdf", "report.sftg", storage_key.public_key(),
    sender_private_key=client_key)

# Storage: check the sender signature, verify + decrypt, then sign a receipt
got = SecureFileTransfer().decrypt_transfer_file(
    "report.sftg", "report.pdf", storage_key,
    sender_public_key=client_key.public_key())
receipt = SecureFileTransfer.make_receipt(got, storage_key, "storage-01")

# Client: check the receipt matches what it sent
rsa_keys.verify_delivery_receipt(receipt, storage_key.public_key(),
                                 info.transfer_id, info.file_sha256,
                                 expected_receiver_id="storage-01")
```

The sender signature is optional so the pipeline still works before Person B
has a key directory, but the gateway should always pass `sender_public_key`.

`encrypt_stream` / `decrypt_stream` accept any file-like object
(`io.BytesIO`, `socket.makefile("rb")`, ...).

Design reasoning: `DESIGN_NOTES.md`. AI use and sources: `AI_USE_AND_SOURCES.md`.
