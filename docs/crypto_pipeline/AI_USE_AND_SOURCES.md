# AI Use Disclosure and Sources (Person A)

Shania: I used Claude (Anthropic), an AI assistant, throughout my part of the project. It helped me find an open-source AES project on GitHub and confirm that its MIT license allowed us to build on it. It then drafted the crypto_pipeline code that extends that project (AES-256-CBC encryption, per-chunk HMAC integrity checks, RSA-OAEP key wrapping and RSA-PSS signed receipts), along with the unit tests, the demo script and the design notes. I also used it to explain concepts I found difficult, to find and debug errors, and to review the code against the project rubric. I ran the tests and the demo, reviewed the final code, and made sure I can explain how each part works. I take full responsibility for the final code and for this report.

Sam: I used Claude, an AI assistant made by Anthropic, as a development and writing aid during this project. On the gateway side, it helped draft and review code for the TLS server, API key management, rate limiting and two-factor authentication. It also helped write additional unit tests and the admin command-line tool. I reviewed, tested and edited all AI-assisted work, confirmed that all 114 tests and the end-to-end demo pass, and take full responsibility for the final code and report.

## AI use

Claude, an AI assistant made by Anthropic, was used in developing Person A's
cryptographic pipeline. It was used to:

- Find and evaluate an open-source base project and check its license.
- Draft the team code in `crypto_pipeline/` that extends the upstream class
  (per-chunk HMAC, SHA-256 verification, PKCS#7, RSA-OAEP wrapping,
  RSA-PSS receipts, and the fixes listed in `ATTRIBUTION.md`).
- Draft the unit tests in `tests/` and the `demo.py` script.
- Draft the design-justification notes in `DESIGN_NOTES.md`.
- Review the code against the grading rubric and add hardening: strict
  header validation, safe filenames, RSA key checks, owner-only temp files,
  required receipt checks, the optional sender signature, and the tests in
  `tests/test_hardening.py`.

The team member (Person A) reviewed the code, ran the tests, and is
responsible for understanding and explaining every design decision. All
cryptographic primitives come from established libraries.

## Open-source code reused

- **AES-Encryption-Classes** by Tasos M Adamopoulos, MIT License.
  https://github.com/tasos-py/AES-Encryption-Classes (commit f51393b).
  The Python class `aes_encryption.py` is included unmodified in
  `third_party/tasos_aes_encryption/` with its license. Our code subclasses
  it. `ATTRIBUTION.md` lists exactly which parts are upstream and which are ours.

Also reviewed but not used: **pyAesCrypt** (github.com/marcobellaccini/pyAesCrypt,
Apache-2.0). It is a full file format with a single whole-file HMAC, so it
was harder to extend cleanly than a small class.

## Libraries used

- `pycryptodome` (BSD / public domain parts): AES-CBC, HKDF, PBKDF2,
  HMAC and random bytes inside the upstream class.
- `cryptography` (pyca), Apache-2.0 / BSD-3-Clause: RSA-OAEP, RSA-PSS,
  PKCS#8 key storage, and the reference PKCS7 used in tests.
- Python standard library: `hashlib` (SHA-256), `hmac` (HMAC,
  `compare_digest`), `secrets`.

## References

- NIST FIPS 197: Advanced Encryption Standard (AES).
- NIST SP 800-38A: Block Cipher Modes (CBC; test vectors used in tests).
- NIST SP 800-57 Part 1: Key management, key-size equivalences.
- NIST FIPS 180-4: Secure Hash Standard (SHA-256).
- RFC 2104: HMAC. RFC 5869: HKDF. RFC 5652 section 6.3: PKCS#7 padding.
- RFC 8017: PKCS #1 v2.2 (RSA-OAEP and RSA-PSS).
- RFC 7366: Encrypt-then-MAC for TLS.
- OWASP Password Storage Cheat Sheet (PBKDF2 iteration counts).
- M. Bellare and C. Namprempre, "Authenticated Encryption: Relations among
  Notions and Analysis of the Generic Composition Paradigm," ASIACRYPT 2000.
- S. Vaudenay, "Security Flaws Induced by CBC Padding," EUROCRYPT 2002.
- D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on
  the RSA Encryption Standard PKCS #1," CRYPTO 1998.
