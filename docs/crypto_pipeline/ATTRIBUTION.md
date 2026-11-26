# What is upstream and what the team added

## Base project (credited)

**AES-Encryption-Classes** by Tasos M Adamopoulos, MIT License
https://github.com/tasos-py/AES-Encryption-Classes (commit `f51393b`, 2020-04-15)

Only the Python class `aes_encryption.py` is used. It is stored **unmodified**
in `third_party/tasos_aes_encryption/` with its original `LICENSE`, as the MIT
license requires. We extend it by **subclassing**, so upstream code and team
code stay in separate files and are easy to tell apart.

## File-by-file

| File | Origin |
|---|---|
| `third_party/tasos_aes_encryption/aes_encryption.py` | **Upstream**, unmodified |
| `third_party/tasos_aes_encryption/LICENSE` | **Upstream** MIT license |
| `crypto_pipeline/secure_transfer.py` | **Team**: subclass of upstream `AesEncryption` |
| `crypto_pipeline/padding.py` | **Team**: hand-written PKCS#7 |
| `crypto_pipeline/integrity.py` | **Team**: per-chunk HMAC, SHA-256 |
| `crypto_pipeline/rsa_keys.py` | **Team**: RSA-OAEP wrap, RSA-PSS receipts |
| `crypto_pipeline/errors.py`, `__init__.py` | **Team** |
| `tests/test_padding.py`, `test_integrity.py`, `test_rsa_keys.py`, `test_secure_transfer.py`, `test_upstream_base.py`, `test_hardening.py`, `crypto_helpers.py`, `crypto_pipeline/demo.py` | **Team** (Person A) |

## Feature-by-feature

| Feature | Upstream gave us | Team added or changed |
|---|---|---|
| AES-CBC | `_cipher()` AES-CBC object (pycryptodome) | Forced AES-256-CBC (upstream default AES-128, also allows CFB); streamed as one CBC chain across chunks |
| IV handling | `_random_bytes()` CSPRNG IV | IV stored in an HMAC-protected header; fresh IV + salt + key per transfer |
| Key derivation | `_keys()`: HKDF-SHA256 into separate AES and HMAC keys | Master key is random per transfer and RSA-wrapped |
| PKCS#7 | Used pycryptodome `pad`/`unpad` | Our own `pkcs7_pad`/`pkcs7_unpad`, checked against the library |
| HMAC | One HMAC over the whole file, checked at the end | HMAC on **every chunk**, binding sequence number, final flag, transfer id, IV; plus header HMAC |
| Whole-file hash | None | SHA-256 of plaintext, sealed in the RSA block, verified at the end |
| Key exchange | Shared password or pre-shared key only | RSA-OAEP-SHA256 key wrapping with transfer id as label |
| Receipts | None | RSA-PSS-SHA256 signed delivery receipts |
| Error handling | Prints errors and returns `None` | Raises (fail closed) |
| PBKDF2 (password mode) | 20,000 iterations | 210,000 iterations |
| Output file | Regex rename, may leave plaintext on error | Temp file (O_EXCL, mode 0600), renamed only after all checks pass |
| Input validation | Slices the input by fixed offsets; no checks | Every header field type/range checked, chunk size capped, safe filenames, duplicate JSON keys rejected, RSA keys must be RSA and >= 2048 bits |
| Sender authentication | None | Optional RSA-PSS signature over the header, required by the receiver when it passes the sender's public key |
