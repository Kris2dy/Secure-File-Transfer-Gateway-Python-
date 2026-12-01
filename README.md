# Secure File Transfer Gateway (Python)

CYS 492 final project. A TLS file-transfer gateway that encrypts every file at
rest with AES-256-CBC, checks integrity with HMAC-SHA256 and SHA-256, wraps
keys with RSA-OAEP, and returns RSA-PSS signed delivery receipts. Access is
controlled with signed API keys, rate limiting, lockout and two-factor
authentication for sensitive files.

| Part | Owner | Folder |
|---|---|---|
| Cryptographic pipeline | Shania (Person A) | `crypto_pipeline/` |
| TLS gateway, API keys, rate limiting, 2FA, admin CLI | Sam (Person B) | `gateway/` |
| Encrypted storage + integration layer | Both | `gateway/secure_storage.py`, `gateway/client.py` |
| Open-source AES base (MIT) | Tasos M Adamopoulos | `third_party/tasos_aes_encryption/` |

## How it works

```
client (gateway/client.py)
  │  TLS 1.2+ (certificate checked)
  ▼
gateway/gateway_server.py
  rate limits → API key (HMAC, permissions, expiry, revocation) → file-name checks
  → 2FA for sensitive files (password + key-file challenge)
  ▼
gateway/secure_storage.py
  ▼
crypto_pipeline/secure_transfer.py
  AES-256-CBC (random IV) + PKCS#7 + per-chunk HMAC-SHA256 (encrypt-then-MAC)
  + whole-file SHA-256 + RSA-OAEP key wrap + RSA-PSS signatures
  ▼
storage_data/{normal,sensitive}/<name>.sftg   (ciphertext only)
```

Full walkthrough: [`docs/INTEGRATION.md`](docs/INTEGRATION.md).

### Class concepts used

| Concept | Where |
|---|---|
| AES block cipher in CBC mode, random IV | `crypto_pipeline/secure_transfer.py` (on top of `third_party/`) |
| PKCS#7 padding | `crypto_pipeline/padding.py` |
| HMAC and SHA-256 integrity | `crypto_pipeline/integrity.py` |
| RSA key wrapping and digital signatures | `crypto_pipeline/rsa_keys.py` |
| TLS transport | `gateway/gateway_server.py`, `gateway/dev_tls.py` |
| Authentication, authorization, API keys | `gateway/auth_keys.py` |
| Two-factor authentication (PBKDF2 password + challenge-response) | `gateway/two_factor.py` |
| Rate limiting and brute-force lockout | `gateway/rate_limiter.py` |

## Setup

Python 3.10 or newer. Run every command from the repo root.

```bash
pip install -r requirements.txt
```

## Run the demos

```bash
# Whole system: starts the real TLS gateway in a temp folder, uploads,
# downloads, uses 2FA, then runs attacks that must fail
python -m gateway.demo_end_to_end            # straight through
python -m gateway.demo_end_to_end --pause    # waits for Enter between steps
python -m gateway.demo_end_to_end --keep     # keeps the temp folder to inspect

# Crypto pipeline only: encrypt, decrypt, and tampering that must be rejected
python -m crypto_pipeline.demo
```

The end-to-end demo should finish with `All checks passed.` It never touches
the real `secrets/` or `storage_data/` folders.

## Run the gateway yourself

```bash
python -m gateway.admin make-cert                       # cert.pem + secrets/key.pem
python -m gateway.admin add-user alice                  # prompts for a password, writes alice.keyfile
python -m gateway.admin issue-key --perm upload --perm download --max-size 5000000 --ttl 3600
python -m gateway.admin revoke <api key or key id>
python -m gateway.gateway_server                        # listens on https://127.0.0.1:8443
```

Endpoints:

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/auth/challenge` | password → one-time 2FA challenge |
| POST | `/api/v1/files/upload` | `X-API-Key`, `X-File-Name`, optional `X-Sensitive: true` |
| GET | `/api/v1/files/download?name=...` | `X-API-Key`, plus challenge headers for sensitive files |
| GET | `/api/v1/keys/receipt` | public key for checking delivery receipts |

All secrets live under `secrets/`, which is git-ignored. Never commit key
files or `*.pem` keys (only the public `cert.pem` is tracked).

## Tests

```bash
python -m unittest discover -s tests -t . -v    # 114 tests
```

## Documentation

- [`docs/INTEGRATION.md`](docs/INTEGRATION.md): how the gateway and crypto pipeline fit together
- [`docs/crypto_pipeline/DESIGN_NOTES.md`](docs/crypto_pipeline/DESIGN_NOTES.md): crypto design decisions and justification
- [`docs/crypto_pipeline/Threats_and_Weaknesses_PersonA.md`](docs/crypto_pipeline/Threats_and_Weaknesses_PersonA.md): threat model and known weaknesses
- [`docs/crypto_pipeline/ATTRIBUTION.md`](docs/crypto_pipeline/ATTRIBUTION.md): what came from the upstream AES project and what the team wrote

## AI use and sources

The course requires that all AI use be disclosed.

- Crypto pipeline and integration layer: Claude (Anthropic) was used to draft
  code, tests and documentation, which Shania reviewed and is responsible for.
  Details: [`docs/crypto_pipeline/AI_USE_AND_SOURCES.md`](docs/crypto_pipeline/AI_USE_AND_SOURCES.md).
- Gateway (`gateway_server.py`, `auth_keys.py`, `rate_limiter.py`,
  `two_factor.py`, `admin.py`): Sam used Claude, an AI assistant made by
  Anthropic, as a development and writing aid. It helped draft and review code
  for the TLS server, API key management, rate limiting and two-factor
  authentication, and helped write additional unit tests and the admin
  command-line tool. Sam reviewed, tested and edited all AI-assisted work,
  confirmed that all 114 tests and the end-to-end demo pass, and takes full
  responsibility for the final code.

Open-source code: [AES-Encryption-Classes](https://github.com/tasos-py/AES-Encryption-Classes)
by Tasos M Adamopoulos (MIT, commit f51393b), included unmodified in
`third_party/tasos_aes_encryption/` with its `LICENSE`.
