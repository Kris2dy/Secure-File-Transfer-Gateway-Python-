# Design Justification: Person A Cryptographic Pipeline

Notes for the Word write-up. Each section says what we did, which class
concept it shows, and why it is the right choice.

## 0. Why we built on AES-Encryption-Classes

**What:** We started from the MIT-licensed `AesEncryption` class by Tasos M
Adamopoulos (github.com/tasos-py/AES-Encryption-Classes) and extended it by
subclassing (`SecureFileTransfer`). The upstream file is kept unmodified.

**Why this base:**
- It already uses AES in **CBC** mode, random IVs, **HKDF** to derive
  separate AES and HMAC keys, and **encrypt-then-MAC**. These are the right
  foundations, so we did not reinvent them.
- It uses a vetted library (pycryptodome), not a hand-written cipher.
- The MIT license allows reuse and modification as long as the copyright
  notice and license are kept, which we do.

**Why it was not enough on its own (what we added):**
- One HMAC for the whole file, checked only at the end. A file gateway
  needs to reject a bad chunk as soon as it arrives, and to catch reordered
  or dropped chunks, so we added per-chunk tags with sequence numbers.
- Only password or pre-shared-key mode. Two parties who have never met
  cannot share a key safely, so we added RSA-OAEP key wrapping.
- No whole-file hash and no receipts, so we added SHA-256 and RSA-PSS.

**What we fixed:** upstream prints errors and returns `None`. In a gateway
that means a failed MAC check could look like an empty file instead of an
attack. We override the error handler to raise (fail closed). We also force
AES-256-CBC (upstream defaults to AES-128 and allows CFB), raise PBKDF2
iterations from 20,000 to 210,000, and write output atomically.

Subclassing (instead of editing the upstream file) keeps a clean line
between their code and ours, makes credit obvious to a grader, and would
let us pick up upstream fixes later.

## 1. AES-256 in CBC mode (Week 3, symmetric crypto)

**What:** Files are encrypted with AES-256-CBC using the upstream class's
`_cipher()` (pycryptodome). The file is one continuous CBC chain cut into
64 KiB chunks: the cipher object keeps its chain state between calls.

**Why:**
- CBC is required by the course for block-cipher encryption.
- CBC chains each block to the previous ciphertext, so identical plaintext
  blocks encrypt differently. ECB would leak patterns (the "ECB penguin").
  A test (`test_cbc_hides_repeated_blocks`) shows this.
- AES-256 gives a large security margin and is a NIST standard (FIPS 197).
- Using a vetted library instead of hand-written AES avoids timing side
  channels and implementation bugs. This matches the brief's risk plan.
- Chunking lets us stream large files with constant memory and MAC each
  piece as it is sent.
- Verified against the NIST SP 800-38A CBC-AES256 known-answer vector,
  run through the upstream cipher object.

## 2. IV handling

**What:** A fresh 16-byte IV and a fresh 16-byte HKDF salt for every
transfer, from the upstream `_random_bytes()` (pycryptodome's CSPRNG). Both
are sent in the header and covered by the header HMAC.

**Why:**
- CBC needs an **unpredictable** IV, not only a unique one. A predictable
  IV lets an attacker run chosen-plaintext attacks (the BEAST attack on
  TLS 1.0 used exactly this).
- The IV does not need to be secret, but it must not be changeable. If an
  attacker could change the IV, they could flip bits in the first plaintext
  block. Putting it under the HMAC prevents that.
- One IV per transfer (not per chunk) is enough because the chunks form a
  single CBC chain: the last ciphertext block of one chunk is the IV for the
  next, which is what CBC does internally anyway.
- A fresh master key (and salt) is generated for every transfer, so the
  derived AES key is new each time and an IV is never reused under a key.

## 3. PKCS#7 padding

**What:** Hand-written `pkcs7_pad` / `pkcs7_unpad`, applied only to the
final chunk. Unpadding checks every pad byte, not only the last one.

**Why:**
- CBC needs input that is a multiple of 16 bytes. PKCS#7 is the standard
  padding (RFC 5652) and is never ambiguous, because aligned data still
  gets a full block of padding.
- We wrote it ourselves to show the concept; a test proves it is
  byte-identical to the `cryptography` library's PKCS7 for lengths 0 to 49.
- Strict validation and a generic error message reduce padding-oracle risk.
  The real protection is encrypt-then-MAC (next section): tampered data is
  rejected before it is ever unpadded.

## 4. Per-chunk HMAC-SHA256, encrypt-then-MAC (Week 5, hash functions)

**What:** Each encrypted chunk gets
`HMAC-SHA256(mac_key, label || transfer_id || IV || seq || is_final || length || ciphertext)`.
The receiver verifies the tag **before** decrypting.

**Why:**
- CBC alone gives confidentiality, not integrity: an attacker can flip
  bits in the ciphertext and change the plaintext predictably.
- **Encrypt-then-MAC** is the order proven secure by Bellare and Namprempre
  (2000). MAC-then-encrypt (what old TLS did) led to padding-oracle attacks
  such as Lucky13 and POODLE.
- **Sequence number** stops chunks from being reordered, replayed or
  dropped. The receiver uses its own counter, not the one in the packet.
- **is_final flag** stops truncation: only the real last chunk has it, so
  cutting the stream early fails.
- **transfer_id and IV** in the tag stop chunks from one transfer being
  spliced into another.
- **Separate keys** for AES and HMAC (key separation), derived with the
  upstream HKDF-SHA256 from one random master key and a random salt.
- Upstream used one HMAC for the whole file; we moved to one per chunk.
- **Constant-time comparison** (`hmac.compare_digest`) so the time taken does
  not reveal how many tag bytes were correct.
- The header (IV, sizes, chunk count, wrapped key) has its own HMAC with a
  different domain label, so header and chunk tags can never be confused.
- Per-chunk tags (instead of one tag at the end) let the receiver reject a
  bad chunk immediately, without buffering the whole file.

## 5. Whole-file SHA-256

**What:** The sender hashes the plaintext and seals the 32-byte digest
inside the RSA-wrapped block. The receiver hashes what it rebuilt and
compares in constant time.

**Why:**
- Chunk tags prove each piece is authentic; the file digest is an
  end-to-end check that the reassembled whole is exactly the original, and
  gives one fingerprint for the whole file.
- It is the value the receiver signs in the delivery receipt, so both sides
  agree on exactly which file was delivered.
- Sealing it inside the RSA blob keeps it secret. A clear-text hash on the
  storage server would let anyone confirm "this ciphertext is file X".
- Output is written to a `.partial` file and only renamed after every check
  passes, so unverified plaintext is never left behind.

## 6. RSA-OAEP key wrapping (Week 4, asymmetric crypto)

**What:** The 32-byte master key plus the 32-byte file digest are
encrypted with the receiver's RSA public key using OAEP with SHA-256 (via
the `cryptography` library). The transfer_id is the OAEP label. The
receiver unwraps the master key and runs the upstream HKDF with the salt
from the header to get the same AES and HMAC keys.

**Why:**
- Hybrid encryption: RSA solves key distribution, AES does the bulk work.
  RSA is too slow and too small to encrypt files directly.
- **OAEP** is randomised and secure against chosen-ciphertext attacks.
  Textbook RSA is deterministic and malleable, and PKCS#1 v1.5 encryption
  is broken by Bleichenbacher's attack (and ROBOT in 2017).
- The OAEP **label** binds the wrapped key to one transfer, so it cannot be
  replayed into another header.
- **3072-bit** keys give about 128-bit security (NIST SP 800-57), matching
  AES-256 and SHA-256 in strength. Keys under 2048 bits are refused.
- Private keys can be saved encrypted with a password (PKCS#8).
- Unwrap failures all give the same error, so the receiver is not an oracle.

## 7. RSA-PSS signed delivery receipts

**What:** After full verification, the receiver signs a JSON receipt
(transfer_id, receiver_id, filename, size, SHA-256, time) with RSA-PSS
SHA-256. The sender checks the signature **and** that the transfer_id and
digest match what it sent.

**Why:**
- Gives **non-repudiation**: only the receiver's private key can make the
  signature, so it cannot later deny receiving that exact file. An HMAC
  cannot do this because both sides share the key.
- **PSS** has a tight security proof and is what TLS 1.3 requires for RSA
  signatures, unlike PKCS#1 v1.5 signatures.
- Canonical JSON (sorted keys) so signer and verifier sign the same bytes.
- Checking transfer_id and digest stops an old, genuinely signed receipt
  from being replayed for a different file.

## 7b. Sender signature (origin authentication)

**What:** The sender can sign `MAGIC || header` with its own RSA-PSS key.
The header records the SHA-256 fingerprint of that key. A receiver that
passes `sender_public_key` rejects any container without a valid signature
from exactly that key.

**Why:** Without it, anyone who knows the receiver's *public* key can build
a valid container (HMAC only proves "someone who had the session key", and
the sender picks the session key). The header contains the RSA-wrapped
block, which seals the file's SHA-256, so signing the header also binds
the sender to the exact file content: sender-side non-repudiation that
mirrors the receiver's signed receipt.

## 7c. Input validation (secure coding)

A valid header HMAC only proves the header came from whoever made the
transfer, and a malicious sender has those keys too. So after the HMAC the
receiver still checks every field: algorithm names must match the one
suite we support (no downgrade), IV/salt/transfer id have exact lengths,
`chunk_size` must be a multiple of 16 and at most 16 MiB (memory DoS
guard), `num_chunks` must match `file_size`, integers must be real
integers, duplicate JSON keys are refused, and the filename is reduced to
a bare name with no `/`, `\`, `..` or control characters (path traversal
and log injection). RSA keys loaded from PEM must be RSA and >= 2048 bits.
The decrypt temp file is created with `O_EXCL` and mode `0600`, so another
local user cannot read plaintext mid-write or pre-plant a symlink.
Receipt checks for transfer id and digest are now required arguments.

## 8. Known limitations (good to mention honestly)

- Sender signatures are optional in the API and only help if the receiver
  gets the sender's public key from a trusted source. There is no PKI or
  key directory yet; Person B's API keys, 2FA and TLS cover sender
  identity at the gateway until then.
- AES-GCM would give encryption and integrity in one step and is what TLS
  1.3 uses. We used CBC + HMAC because the course requires CBC, and doing
  encrypt-then-MAC ourselves shows both concepts explicitly.
- Python cannot reliably wipe keys from memory.
- Two crypto libraries are used: pycryptodome (needed by the upstream
  class) and `cryptography` (for RSA). Both are well-known and maintained.
  Using one would be simpler; we kept the upstream code unchanged instead.
- The upstream file is from 2020 and is not actively maintained, which is
  one more reason we kept it isolated and covered it with our own tests.
- Two passes over the file (hash, then encrypt) means the source must be
  seekable. If the file changes between passes, the receiver detects it.

## 9. Attacks the tests demonstrate being blocked

Bit flip in ciphertext, reordered chunks, dropped chunk, truncated stream,
trailing data, header tampering, chunk spliced from another transfer,
wrong recipient key, wrong OAEP label, forged receipt, receipt signed by
the wrong key, receipt replayed for a different file.
