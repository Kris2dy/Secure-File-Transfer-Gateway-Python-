---
title: "Security Design Justification: Threats, Mitigations and Remaining Weaknesses (Cryptographic Pipeline)"
---

# Security Design Justification: Cryptographic Pipeline

*Section for the final report. Covers Person A's part of the Secure File Transfer Gateway: the AES-CBC, PKCS#7, HMAC, SHA-256 and RSA pipeline. Person B's section covers TLS, the gateway, API keys, rate limiting and 2FA.*

## 1. Threat model

We protect a file on its way from a client, through the API gateway, to the storage server, and while it sits on storage. We assume the following attackers:

| Attacker | What they can do |
|---|---|
| **Network attacker** (between client, gateway and storage) | Read, change, drop, reorder, replay or inject bytes. TLS stops most of this on the wire, but we do not want the file's safety to depend on TLS alone. |
| **Curious or compromised storage / gateway operator** | Read and change everything stored on disk, including old containers. |
| **Malicious sender** | Knows the receiver's public key (it is public) and can build containers with hostile header values. |
| **Dishonest party after the fact** | A receiver that later denies getting a file, or a sender that later denies sending it. |
| **Local user on the storage host** | Can read world-readable files and create files or symlinks in shared folders. |

**Assets:** confidentiality of file contents, integrity and completeness of the file, the session keys, and proof of who sent and who received what.

**Out of scope for this part:** stealing a party's private key from their machine, and denial of service on the network itself (Person B's rate limiter).

## 2. Course concepts used

| Course concept | Week | Where it is used |
|---|---|---|
| Symmetric block cipher, CBC mode, IVs, padding | 3 | AES-256-CBC, fresh random IV per transfer, PKCS#7 |
| Asymmetric crypto: encryption and digital signatures | 4 | RSA-OAEP key wrapping, RSA-PSS delivery receipts and sender signatures |
| Hash functions and MACs | 5 | HMAC-SHA256 per chunk and on the header, SHA-256 whole-file digest, HKDF-SHA256 key derivation |
| Authentication | 6 | Origin authentication through the sender's signature, receiver authentication through the receipt |
| Secure coding | all | Input validation, fail-closed errors, constant-time comparisons, CSPRNG randomness, safe temp files |

## 3. Threats and how each design choice stops them

| # | Threat | Design choice that mitigates it | Why it works (course link) |
|---|---|---|---|
| T1 | Attacker reads the file in transit or on storage | **AES-256-CBC** with a fresh random 256-bit master key per transfer | Only someone holding the key can decrypt. A new key every transfer limits damage if one key leaks (Wk 3). |
| T2 | Identical files or blocks produce identical ciphertext, leaking patterns | **CBC chaining** plus a **fresh, unpredictable IV** from a CSPRNG | Each block is XORed with the previous ciphertext, so repeats look random. ECB would leak them (the "ECB penguin"); our test proves CBC does not (Wk 3). |
| T3 | Chosen-plaintext attack using a predictable IV (the BEAST attack on TLS 1.0) | IV comes from pycryptodome's CSPRNG (`get_random_bytes`, which reads the OS randomness source), never a counter or `random` | CBC needs an IV that cannot be guessed, not only one that is unique (Wk 3). |
| T4 | Bit-flipping: change ciphertext to change plaintext in a predictable way | **HMAC-SHA256 on every chunk, encrypt-then-MAC**, checked **before** decryption | CBC alone gives confidentiality, not integrity. Any changed bit breaks the tag, so tampered data is rejected before it is decrypted (Wk 5). |
| T5 | Padding-oracle attack (Vaudenay 2002, POODLE, Lucky13) | Encrypt-then-MAC, strict PKCS#7 check of every pad byte, and one generic error message | Tampered ciphertext never reaches the unpadder, so the attacker learns nothing from padding errors. MAC-then-encrypt is what made old TLS vulnerable (Wk 3, Wk 5). |
| T6 | Reordering, replaying or dropping chunks | **Sequence number** inside each chunk's HMAC. The receiver uses its own counter, not the one in the packet | A chunk moved to a different position is checked against the wrong number and fails (Wk 5). |
| T7 | Truncation: cutting the file short | **is_final flag** in the HMAC, a chunk count in the authenticated header, and a check for trailing data | Only the real last chunk carries `is_final=1`. A shortened stream ends without it and is rejected (Wk 5). |
| T8 | Splicing a chunk from another transfer | **transfer_id and IV** are part of every chunk's HMAC input, and each transfer has its own keys | A chunk from transfer A does not verify under transfer B's key and id (Wk 5). |
| T9 | Changing the header (IV, sizes, chunk count, filename) | **Header HMAC** with its own domain label (`SFTG-HEADER-v1`) | The IV must be protected because changing it flips bits in the first block. A separate label keeps header and chunk tags from being swapped (Wk 5). |
| T10 | Timing attack that guesses a tag one byte at a time | `hmac.compare_digest` for every tag and digest comparison | Takes the same time wherever the first wrong byte is (Wk 5, secure coding). |
| T11 | Using one key for two jobs | **HKDF-SHA256** derives separate AES and HMAC keys from the master key and a random salt | Key separation: a weakness in one use cannot spill into the other (Wk 5). |
| T12 | Two parties have no shared secret, and sharing a password is unsafe | **RSA-OAEP (SHA-256) key wrapping**, hybrid encryption | The master key is encrypted to the receiver's public key, so only the receiver's private key opens it. RSA handles key exchange and AES handles the bulk data, as in TLS and PGP (Wk 4). |
| T13 | Chosen-ciphertext attacks on RSA (Bleichenbacher 1998, ROBOT 2017) | **OAEP padding**, never textbook RSA or PKCS#1 v1.5. Every unwrap failure gives the same error | OAEP is randomised and IND-CCA2 secure. Identical errors stop the receiver acting as an oracle (Wk 4). |
| T14 | Replaying a wrapped key in a different transfer | **transfer_id is the OAEP label** | OAEP authenticates the label, so the wrapped key only opens for its own transfer (Wk 4). |
| T15 | Weak RSA keys | 3072-bit keys by default (about 128-bit security per NIST SP 800-57). Keys under 2048 bits and non-RSA keys are refused at load time | Matches the strength of AES-256 and SHA-256, so RSA is not the weakest link (Wk 4). |
| T16 | Chunks are each fine, but the rebuilt file is wrong | **Whole-file SHA-256** sealed inside the RSA-wrapped block and checked at the end | An end-to-end check over the whole file. Sealing it means storage cannot use the hash to confirm "this ciphertext is file X" (Wk 5). |
| T17 | Receiver later denies getting the file | **RSA-PSS signed delivery receipt** with transfer id, filename, size, SHA-256 and time. The sender must check the id, digest and receiver id | Only the receiver's private key can produce it, which gives non-repudiation. An HMAC could not do this, because both sides share the key (Wk 4, Wk 6). |
| T18 | An old, genuine receipt is replayed for another file | Receipt verification **requires** the expected transfer id and SHA-256 | A valid signature is not enough on its own; the receipt must match this transfer (Wk 4). |
| T19 | **Forged sender**: anyone with the receiver's public key builds a valid container | Optional **RSA-PSS sender signature** over the header, with the sender key's fingerprint in the header. A receiver that names the expected sender rejects unsigned or wrongly signed containers | The header contains the wrapped block, which seals the file's SHA-256, so the signature binds the sender to the exact file. This also stops the sender denying it sent the file (Wk 4, Wk 6). |
| T20 | **Malicious sender** sends a header with valid MACs but hostile values (2 GB chunk size, wrong IV length, `../` filename, fake algorithm name) | **Strict input validation after the HMAC**: one accepted algorithm suite, exact field lengths, chunk size at most 16 MiB and a multiple of 16, chunk count must match file size, real integers only, duplicate JSON keys refused, filename reduced to a bare safe name | A valid MAC only proves the header came from whoever made the transfer, and an attacker can be that person. Checking values stops memory exhaustion, path traversal, log injection and downgrade claims (secure coding). |
| T21 | Half-decrypted or unverified plaintext is left on disk, or read by another local user | Plaintext goes to a temp file created with `O_EXCL` and mode `0600`, and is renamed only after **every** check passes. Upstream's "print the error and return None" is replaced with raising an exception (fail closed) | A failed check leaves nothing behind. `O_EXCL` stops a pre-planted symlink from redirecting the output. `0600` keeps other users out (secure coding). |
| T22 | File changes between the hash pass and the encrypt pass (time-of-check to time-of-use) | The sender re-hashes during encryption and refuses to finish if the two hashes differ | The receiver would also reject it, but the sender now fails with a clear error (secure coding). |

### Why CBC + HMAC and not AES-GCM

AES-GCM gives encryption and integrity in one step and is what TLS 1.3 uses. We chose CBC with encrypt-then-MAC because the course requires CBC for block-cipher encryption, and because doing the MAC ourselves shows two separate concepts (confidentiality and integrity) and the reason their order matters. Bellare and Namprempre (2000) proved encrypt-then-MAC secure, so this is a sound composition, not a compromise.

### Why we built on an existing open-source class

We extended Tasos Adamopoulos's MIT-licensed `AesEncryption` class by subclassing it, instead of writing AES ourselves. Hand-written ciphers are a common source of timing leaks and bugs, and the brief's risk plan calls for vetted libraries. The upstream class already had the right foundations (CBC, random IVs, HKDF key separation, encrypt-then-MAC). Our review found four things that were unsafe for a gateway, and we fixed each one in the subclass:

- It printed errors and returned `None`, which meant a failed MAC check could look like an empty file.
- It defaulted to AES-128 and also allowed CFB mode.
- It used only 20,000 PBKDF2 iterations.
- It could leave plaintext behind when decryption failed.

## 4. Remaining weaknesses and mitigation plan

We are open about what the pipeline does **not** do yet. These are ordered from most to least significant.

| # | Weakness | Risk | Realistic mitigation |
|---|---|---|---|
| W1 | **No trusted way to get public keys.** Sender signatures and RSA wrapping are only as good as the public keys each side uses. If an attacker swaps the receiver's public key, the client encrypts to the attacker. | High | Have Person B's gateway publish a **key directory** that maps each API key or user to its RSA public key, served over TLS and signed by a gateway signing key. Check the SHA-256 key fingerprint before use (the code already computes it). In a real deployment, use X.509 certificates from an internal CA. |
| W2 | **Sender signature is optional** in the API, so a careless integration might not require it. | Medium | Make the gateway always pass `sender_public_key` for uploads and reject unsigned containers. Once every client has a key, make the argument required. |
| W3 | **No forward secrecy.** If the receiver's long-term RSA private key leaks later, every stored container wrapped to it can be decrypted. | Medium | Switch key wrapping to an ephemeral key exchange (ECDH with X25519 per transfer, as TLS 1.3 does), or rotate receiver RSA keys on a schedule and re-wrap stored files. Keep private keys encrypted at rest (already supported with PKCS#8 and a password) or in an HSM or OS keystore. |
| W4 | **No key revocation or expiry.** A stolen private key stays valid. | Medium | Add `not_after` dates to the key directory, and a revocation list the gateway checks before accepting a signature or receipt. |
| W5 | **Metadata is visible.** The filename, file size and chunk count are in the header in plain text, so storage can see roughly what the file is. | Low to medium | Move the filename into the RSA-wrapped block, or into an encrypted first chunk. Pad file sizes up to size buckets (for example the next 64 KiB) to hide the exact length. |
| W6 | **Replay of a whole valid container.** Re-uploading the same signed container would be accepted again. | Low | Have the storage side keep a list of seen `transfer_id`s (or a time window plus a timestamp in the signed header) and reject duplicates. |
| W7 | **Keys stay in memory.** Python cannot reliably wipe secrets from RAM, so a memory dump could expose session keys. | Low | Keep key lifetimes short (already done: one transfer). For production, do the crypto in a library or service that can zero memory, or in an HSM. |
| W8 | **One `SecureFileTransfer` object is not thread-safe**, because the inherited upstream design stores the master key on the object for a moment. | Low | Create one object per transfer (the README already does this), or add a lock if the gateway becomes multithreaded. |
| W9 | **Two crypto libraries** (pycryptodome for the upstream class, `cryptography` for RSA) mean more code to keep patched, and the upstream class is not actively maintained. | Low | Pin versions in `requirements.txt`, run `pip-audit` in CI, and keep the upstream file isolated and covered by our own tests (already done) so it could be replaced by a `cryptography`-only version. |
| W10 | **A stale `.partial` file blocks decryption** of that file until someone removes it (a side effect of the `O_EXCL` fix). | Low | Decrypt into a fresh random temp name from `tempfile.mkstemp` in the same folder, and clean up old temp files at startup. |

## 5. How we tested it

53 automated unit tests (Python `unittest`) cover:

- Correct round trips for empty, 1-byte, block-aligned, chunk-aligned and multi-chunk files.
- The NIST SP 800-38A AES-256-CBC known-answer vector.
- PKCS#7 output that matches the `cryptography` library byte for byte.
- These attacks, all rejected:
  - flipped ciphertext bit
  - reordered, dropped or truncated chunks
  - trailing data
  - header tampering
  - chunk spliced from another transfer
  - wrong recipient key
  - wrong OAEP label
  - forged, wrongly signed or replayed receipts
  - unsigned or wrongly signed containers when a sender is required
  - malicious-sender headers (huge chunk size, bad IV length, wrong chunk count, non-integer fields, `..` filename, downgrade claim)
  - weak or non-RSA keys
  - a pre-planted symlink at the temp file path

`demo.py` shows the main attacks being rejected live for the video.

## 6. AI use

Claude (an AI assistant by Anthropic) helped draft the code, tests and this section, and reviewed the code against the grading rubric. Person A reviewed every change, ran the tests and is responsible for explaining each decision. Details are in `AI_USE_AND_SOURCES.md`.
