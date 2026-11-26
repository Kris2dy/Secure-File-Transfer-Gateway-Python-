# How the gateway and the crypto pipeline fit together

```
client (gateway/client.py)
  │  TLS 1.2+ (certificate checked)
  ▼
gateway/gateway_server.py              Person B
  rate limits → API key (HMAC, RBAC, expiry, revocation) → name checks
  → 2FA for sensitive files (password + key-file challenge)
  ▼
gateway/secure_storage.py              integration layer
  ▼
crypto_pipeline/secure_transfer.py     Person A
  AES-256-CBC (random IV) + PKCS#7 + per-chunk HMAC-SHA256 (encrypt-then-MAC)
  + whole-file SHA-256 + RSA-OAEP key wrap + RSA-PSS header signature
  ▼
storage_data/{normal,sensitive}/<name>.sftg   (ciphertext only)
```

## Upload
1. Gateway checks rate limit, API key (`upload` permission, size cap), file name.
2. `EncryptedLocalStorage.save()` encrypts the bytes in memory to the storage
   RSA key and signs the header with the gateway signing key.
3. The new container is read back and fully verified **before** it replaces
   any old file, so a receipt never vouches for a broken file.
4. The storage key signs a delivery receipt (transfer id, file name, size,
   SHA-256). The client checks it against the SHA-256 it computed itself.

## Download
1. Gateway checks rate limit, API key (`download` permission), file name.
2. `locate()` says whether the file is sensitive. If so, 2FA runs **before**
   anything is decrypted.
3. `find()` checks the gateway signature, every chunk HMAC (before decrypting
   that chunk), the padding, the whole-file SHA-256 and that the signed file
   name matches the requested name. Any failure → HTTP 500, nothing served.

## Keys (all in `secrets/`, git-ignored, created on first run)
| File | Purpose |
|---|---|
| `server_secret.key` | HMAC key that signs API keys (Person B) |
| `users.json` | password hashes (PBKDF2) + 2FA key-file secrets (Person B) |
| `revoked_keys.json` | revoked API key ids |
| `storage_rsa.pem` | RSA-OAEP storage key: unwraps file keys, signs receipts |
| `gateway_signing_rsa.pem` | RSA-PSS key: signs every container header |

Lose `storage_rsa.pem` and stored files cannot be decrypted. Back it up.

## Run
```bash
pip install -r requirements.txt
python -m unittest discover -s tests -t . -v     # 75 tests (53 crypto + 22 integration)
python -m gateway.demo_end_to_end --pause        # narrated demo for the video
python -m gateway.gateway_server                 # real server: needs cert.pem + secrets/key.pem
```

## Known limits (worth saying in the write-up)
- Files are encrypted by the gateway, not by the client. TLS protects them in
  transit; the gateway sees plaintext briefly in memory (trusted gateway model).
- Private keys in `secrets/` are not password-protected; file permissions
  (0600) and `.gitignore` are the protection.
- Uploads are held in memory (10 MiB cap), fine for a single-threaded demo server.
- Re-uploading a name overwrites it; there is no versioning or per-user ownership.

AI use: the integration layer, client, demo and tests were drafted with
Claude (Anthropic) at Person A's request. Record this in the team's AI-use
section of the report.
