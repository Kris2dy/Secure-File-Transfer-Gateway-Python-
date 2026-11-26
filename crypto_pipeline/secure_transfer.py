"""
[TEAM-WRITTEN] Secure file transfer built ON TOP OF the upstream
`AesEncryption` class (third_party/tasos_aes_encryption, MIT License).

What we REUSE from upstream (called, not copied)
------------------------------------------------
  AesEncryption.__init__        mode/key-size validation ('CBC', 256)
  AesEncryption.random_key_gen  random 256-bit master key per transfer
  AesEncryption.set_master_key  receiver installs the unwrapped master key
  AesEncryption._keys           HKDF-SHA256(master, salt) -> AES key + HMAC key
                                (key separation: two independent keys)
  AesEncryption._cipher         AES-CBC cipher object (pycryptodome); it keeps
                                the CBC chain state between .encrypt() calls,
                                so we can stream chunk by chunk
  AesEncryption._random_bytes   CSPRNG for the IV and HKDF salt

What we ADD (Person A tasks)
----------------------------
  * Per-chunk HMAC-SHA256 with sequence number, final flag, transfer id and
    IV (upstream has only ONE tag for the whole file, checked at the end)
  * Whole-file SHA-256 of the plaintext, sealed inside the RSA-wrapped block
  * RSA-OAEP wrapping of the per-transfer master key for the recipient
    (upstream only supports shared passwords / pre-shared keys)
  * RSA-PSS signed delivery receipts
  * Our own PKCS#7 (padding.py) instead of pycryptodome's pad/unpad
  * Authenticated header (IV, salt, sizes, chunk count, wrapped key)

What we FIX / HARDEN relative to upstream (overrides)
-----------------------------------------------------
  1. _error_handler: upstream PRINTS the exception and returns None, so a
     failed MAC check would silently hand the gateway `None` instead of
     stopping. We override it to RAISE ("fail closed").
  2. Mode: upstream also allows CFB and defaults to AES-128. The course
     requires CBC, so we force AES-256-CBC.
  3. PBKDF2 iterations: upstream uses 20,000 for its (unused by us) password
     mode; we raise it to 210,000 (OWASP guidance for PBKDF2-HMAC-SHA512)
     in case a teammate calls the inherited password-based methods.
  4. Output handling: upstream decrypt_file() names output by regex and can
     leave plaintext on error; ours writes to a temp file (created
     exclusively, owner-only permissions) and renames only after every
     check passes.
  5. Input validation: every header field is type- and range-checked after
     its HMAC verifies (lengths of IV/salt/id, chunk size cap, chunk count
     consistent with file size, safe filename, expected algorithms). A
     header is only "trusted" in the sense that it came from SOMEONE with
     the keys; a malicious sender has them too, so we still validate.

Optional sender authentication (ADDED)
--------------------------------------
  The sender may pass its own RSA private key. Then the header records the
  SHA-256 fingerprint of the sender's public key, and an RSA-PSS signature
  over MAGIC || header is written after the header tag. A receiver that
  passes `sender_public_key` REQUIRES that signature, so a container made by
  anyone else (who only knows the receiver's PUBLIC key) is rejected.
  Because the header contains the RSA-wrapped block, which seals the file's
  SHA-256, the signature also binds the sender to the exact file content.

Container format ("SFTG2")
--------------------------
    "SFTG2" | header_len (4B) | header JSON | header HMAC (32B)
    [only if header has "sender_key_sha256": sig_len (2B) | RSA-PSS sig]
    per chunk: seq (8B) | is_final (1B) | ct_len (4B) | ciphertext | tag (32B)

Receiver order of checks (this order IS the security argument):
    unwrap master key (RSA-OAEP) -> HKDF keys -> verify header HMAC ->
    [verify sender signature] -> validate every header field ->
    per chunk: check seq, verify HMAC (constant time), THEN decrypt ->
    strip PKCS#7 on final chunk -> verify whole-file SHA-256 ->
    only then release the file and sign a receipt
"""

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO

from cryptography.hazmat.primitives.asymmetric import rsa

from third_party.tasos_aes_encryption import AesEncryption

from . import integrity, rsa_keys
from .errors import CryptoPipelineError, IntegrityError
from .padding import AES_BLOCK_SIZE, pkcs7_pad, pkcs7_unpad

MAGIC = b"SFTG2"
DEFAULT_CHUNK_SIZE = 64 * 1024          # must be a multiple of 16 for CBC
MAX_HEADER_LEN = 64 * 1024              # DoS guard on header parsing
RECORD_PREFIX = struct.Struct(">QBI")   # seq (uint64), is_final (uint8), ct_len (uint32)
MASTER_KEY_LEN = 32                     # 256-bit master key fed to upstream HKDF
DIGEST_LEN = 32                         # SHA-256 output sealed next to the master key
TRANSFER_ID_LEN = 16                    # 128-bit random transfer id
MAX_CHUNK_SIZE = 16 * 1024 * 1024       # DoS guard: a header may not ask us to buffer more
MAX_FILENAME_LEN = 255
SIG_LEN_PREFIX = struct.Struct(">H")    # length of the optional sender signature

# The only algorithm suite we accept. Checking these stops a forged header
# from claiming some other (weaker) mode and confusing a future version.
EXPECTED_SUITE = {
    "version": 2,
    "cipher": "AES-256-CBC",
    "kdf": "HKDF-SHA256",
    "padding": "PKCS7",
    "mac": "HMAC-SHA256 (encrypt-then-MAC, per chunk)",
    "key_wrap": "RSA-OAEP-SHA256",
}


@dataclass
class TransferInfo:
    """What the sender keeps so it can later check the delivery receipt."""
    transfer_id: str
    filename: str
    file_size: int
    file_sha256: str
    num_chunks: int


@dataclass
class ReceivedFile:
    transfer_id: str
    filename: str
    file_size: int
    file_sha256: str
    # Fingerprint of the sender key whose signature was VERIFIED, else None.
    verified_sender_key_sha256: str | None = None


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def safe_filename(name: str) -> str:
    """INPUT VALIDATION: reduce a filename to a plain name that is safe to
    use on disk or show in a UI.

    * Strips any directory part, for BOTH '/' and '\\' separators, so a
      header saying "..\\..\\Windows\\evil.dll" or "/etc/passwd" cannot be
      used for path traversal by code that saves the file under its name.
    * Rejects '', '.', '..', control characters (incl. NUL and newlines,
      which enable log injection) and over-long names.
    """
    if not isinstance(name, str):
        raise CryptoPipelineError("bad filename")
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if (base in ("", ".", "..") or len(base) > MAX_FILENAME_LEN
            or any(ord(c) < 32 or ord(c) == 127 for c in base)):
        raise CryptoPipelineError("bad filename")
    return base


def _is_int(x) -> bool:
    """True for real ints only (JSON true/false would pass isinstance(x, int))."""
    return isinstance(x, int) and not isinstance(x, bool)


def _no_duplicate_keys(pairs):
    """json.loads hook: reject {"a":1,"a":2}. Different JSON parsers keep
    different duplicates, which is a classic way to make two components
    disagree about what a message says."""
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate key in header")
        obj[k] = v
    return obj


def _read_exact(src: BinaryIO, n: int) -> bytes:
    """Read exactly n bytes; a short read means the stream was truncated."""
    buf = src.read(n)
    if len(buf) != n:
        raise IntegrityError("stream truncated")
    return buf


class SecureFileTransfer(AesEncryption):
    """Upstream AesEncryption, extended into a chunked, RSA-keyed,
    integrity-checked file transfer engine.

    One instance can be reused; every transfer gets its own fresh master
    key, salt, IV and transfer id.
    """

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE):
        # FIX 2: force AES-256 in CBC mode (upstream default is AES-128,
        # and it also allows CFB, which the course does not accept).
        super().__init__(mode="CBC", size=256)
        # FIX 3: stronger PBKDF2 if the inherited password mode is ever used.
        self.key_iterations = 210_000
        # Upstream base64-encodes by default; we work with raw bytes.
        self.base64 = False
        if chunk_size <= 0 or chunk_size % AES_BLOCK_SIZE != 0:
            raise ValueError("chunk_size must be a positive multiple of 16")
        self.chunk_size = chunk_size

    # ------------------------------------------------------------------
    # FIX 1: fail closed instead of printing errors.
    # ------------------------------------------------------------------
    def _error_handler(self, exception):
        """Upstream prints the error and lets the method return None. For a
        security gateway that is dangerous (a tampered file would look like
        an empty result), so we re-raise as our own exception type."""
        raise CryptoPipelineError(str(exception)) from exception

    # ------------------------------------------------------------------
    # Sender side
    # ------------------------------------------------------------------
    def encrypt_stream(self, src: BinaryIO, dst: BinaryIO, filename: str,
                       recipient_public_key: rsa.RSAPublicKey,
                       sender_private_key: rsa.RSAPrivateKey | None = None) -> TransferInfo:
        """Encrypt everything in `src` (must be seekable) for one recipient.

        If `sender_private_key` is given, the header is signed with RSA-PSS
        so the receiver can check who sent it (origin authentication).
        """
        rsa_keys.require_rsa_key(recipient_public_key)
        if sender_private_key is not None:
            rsa_keys.require_rsa_key(sender_private_key, private=True)
        filename = safe_filename(os.path.basename(filename))

        # Pass 1: whole-file SHA-256 of the plaintext (Person A task).
        start = src.tell()
        hasher, file_size = hashlib.sha256(), 0
        for block in iter(lambda: src.read(self.chunk_size), b""):
            hasher.update(block)
            file_size += len(block)
        digest = hasher.digest()
        src.seek(start)
        num_chunks = max(1, -(-file_size // self.chunk_size))   # ceil, >= 1

        # Fresh per-transfer secrets, using UPSTREAM helpers.
        transfer_id = self._random_bytes(16)
        master_key = self.random_key_gen(MASTER_KEY_LEN, raw=True)   # upstream
        salt = self._random_bytes(self._salt_len)                    # upstream
        iv = self._random_bytes(self._iv_len)                        # upstream: fresh IV
        aes_key, mac_key = self._keys(salt, None)                    # upstream HKDF
        cipher = self._cipher(aes_key, iv)                           # upstream AES-CBC

        # ADDED: RSA-OAEP wrap of master_key || sha256, bound to transfer_id.
        # We wrap the master key (not the derived keys); the receiver re-runs
        # upstream HKDF with the salt from the header to get the same keys.
        wrapped = rsa_keys.wrap_session_keys(
            recipient_public_key, master_key, b"", extra=digest, label=transfer_id)

        header_fields = {
            **EXPECTED_SUITE,
            "base": "tasos-py/AES-Encryption-Classes (MIT)",
            "transfer_id": transfer_id.hex(),
            "filename": filename,
            "file_size": file_size,
            "chunk_size": self.chunk_size,
            "num_chunks": num_chunks,
            "salt": _b64(salt),
            "iv": _b64(iv),
            "wrapped_key": _b64(wrapped),
        }
        if sender_private_key is not None:
            header_fields["sender_key_sha256"] = rsa_keys.public_key_fingerprint(
                sender_private_key.public_key())
        header = rsa_keys.canonical_json(header_fields)
        dst.write(MAGIC + struct.pack(">I", len(header)) + header)
        dst.write(integrity.compute_header_tag(mac_key, header))
        if sender_private_key is not None:
            sig = rsa_keys.sign(sender_private_key, MAGIC + header)
            dst.write(SIG_LEN_PREFIX.pack(len(sig)) + sig)

        recheck = hashlib.sha256()      # catches the file changing between passes

        # Pass 2: encrypt each chunk with the upstream CBC object, then MAC it.
        for seq in range(num_chunks):
            plain = src.read(self.chunk_size)
            recheck.update(plain)
            is_final = seq == num_chunks - 1
            if is_final:
                plain = pkcs7_pad(plain)          # ADDED: our own PKCS#7
            ct = cipher.encrypt(plain)            # CBC chain continues across chunks
            tag = integrity.compute_chunk_tag(mac_key, transfer_id, iv,
                                              seq, is_final, ct)
            dst.write(RECORD_PREFIX.pack(seq, int(is_final), len(ct)) + ct + tag)

        self._master_key = None                   # don't keep it on the object

        # TOCTOU check: if the file was edited between pass 1 and pass 2 the
        # sealed digest no longer matches what we encrypted. The receiver
        # would reject it anyway, but failing here gives a clear sender error.
        if src.read(1) or recheck.digest() != digest:
            raise CryptoPipelineError("source changed during encryption")
        return TransferInfo(transfer_id.hex(), filename,
                            file_size, digest.hex(), num_chunks)

    def encrypt_transfer_file(self, in_path: str, out_path: str,
                              recipient_public_key: rsa.RSAPublicKey,
                              sender_private_key: rsa.RSAPrivateKey | None = None) -> TransferInfo:
        with open(in_path, "rb") as src:
            dst = open(out_path, "wb")
            try:
                with dst:
                    return self.encrypt_stream(src, dst, in_path, recipient_public_key,
                                               sender_private_key)
            except Exception:
                os.remove(out_path)             # never leave a half-written container
                raise

    # ------------------------------------------------------------------
    # Receiver side
    # ------------------------------------------------------------------
    def decrypt_stream(self, src: BinaryIO, dst: BinaryIO,
                       private_key: rsa.RSAPrivateKey,
                       sender_public_key: rsa.RSAPublicKey | None = None) -> ReceivedFile:
        """Verify + decrypt. `dst` may hold partial output if this raises;
        decrypt_transfer_file() handles that safely.

        If `sender_public_key` is given, the container MUST carry a valid
        RSA-PSS header signature from that exact key.
        """
        rsa_keys.require_rsa_key(private_key, private=True)
        if sender_public_key is not None:
            rsa_keys.require_rsa_key(sender_public_key)
        if _read_exact(src, len(MAGIC)) != MAGIC:
            raise CryptoPipelineError("not an SFTG2 stream")
        (header_len,) = struct.unpack(">I", _read_exact(src, 4))
        if header_len > MAX_HEADER_LEN:
            raise CryptoPipelineError("header too large")
        header_bytes = _read_exact(src, header_len)
        header_tag = _read_exact(src, integrity.TAG_SIZE)

        try:
            hdr = json.loads(header_bytes, object_pairs_hook=_no_duplicate_keys)
            transfer_id = bytes.fromhex(hdr["transfer_id"])
            wrapped = _unb64(hdr["wrapped_key"])
            salt = _unb64(hdr["salt"])
        except (ValueError, KeyError, TypeError):
            raise CryptoPipelineError("malformed header") from None
        if len(transfer_id) != TRANSFER_ID_LEN or len(salt) != self._salt_len:
            raise CryptoPipelineError("malformed header")

        # ADDED: RSA-OAEP unwrap. mac_key_len=0 because only the master key
        # (plus the 32-byte digest in `extra`) is wrapped.
        master_key, _, expected_digest = rsa_keys.unwrap_session_keys(
            private_key, wrapped, label=transfer_id,
            enc_key_len=MASTER_KEY_LEN, mac_key_len=0)
        if len(expected_digest) != DIGEST_LEN:
            raise CryptoPipelineError("session key unwrap failed")
        self.set_master_key(master_key, raw=True)        # upstream
        aes_key, mac_key = self._keys(salt, None)        # upstream HKDF
        self._master_key = None

        # Header is trusted only after its HMAC verifies.
        integrity.verify_header_tag(mac_key, header_bytes, header_tag)

        # ADDED: optional sender signature (origin authentication).
        sender_fp = hdr.get("sender_key_sha256")
        if sender_fp is not None:
            (sig_len,) = SIG_LEN_PREFIX.unpack(_read_exact(src, SIG_LEN_PREFIX.size))
            sig = _read_exact(src, sig_len)
        if sender_public_key is not None:
            if (sender_fp != rsa_keys.public_key_fingerprint(sender_public_key)
                    or not rsa_keys.verify(sender_public_key, MAGIC + header_bytes, sig)):
                raise IntegrityError("sender signature missing or invalid")

        # Validate every field we are about to use, even though the HMAC
        # verified: a malicious SENDER also holds the HMAC key.
        try:
            for k, v in EXPECTED_SUITE.items():
                if hdr.get(k) != v:
                    raise ValueError("unsupported algorithm suite")
            iv = _unb64(hdr["iv"])
            num_chunks, chunk_size = hdr["num_chunks"], hdr["chunk_size"]
            file_size = hdr["file_size"]
            filename = safe_filename(hdr["filename"])
            if len(iv) != self._iv_len:
                raise ValueError("bad IV length")
            if not (_is_int(chunk_size) and 0 < chunk_size <= MAX_CHUNK_SIZE
                    and chunk_size % AES_BLOCK_SIZE == 0):
                raise ValueError("bad chunk size")
            if not (_is_int(file_size) and file_size >= 0):
                raise ValueError("bad file size")
            if not (_is_int(num_chunks)
                    and num_chunks == max(1, -(-file_size // chunk_size))):
                raise ValueError("chunk count does not match file size")
        except (ValueError, KeyError, TypeError):
            raise CryptoPipelineError("malformed header") from None
        max_ct_len = chunk_size + AES_BLOCK_SIZE
        cipher = self._cipher(aes_key, iv)               # upstream AES-CBC
        hasher, total = hashlib.sha256(), 0

        for expected_seq in range(num_chunks):
            seq, is_final, ct_len = RECORD_PREFIX.unpack(
                _read_exact(src, RECORD_PREFIX.size))
            if seq != expected_seq:
                raise IntegrityError("chunk out of order / replayed / missing")
            if ct_len > max_ct_len or ct_len % AES_BLOCK_SIZE != 0 or (ct_len == 0 and is_final):
                raise IntegrityError("bad chunk length")
            ct = _read_exact(src, ct_len)
            tag = _read_exact(src, integrity.TAG_SIZE)
            should_be_final = expected_seq == num_chunks - 1
            if bool(is_final) != should_be_final:
                raise IntegrityError("unexpected final-chunk flag")

            # Encrypt-then-MAC: verify BEFORE decrypting.
            integrity.verify_chunk_tag(mac_key, transfer_id, iv, expected_seq,
                                       should_be_final, ct, tag)
            plain = cipher.decrypt(ct)
            if should_be_final:
                plain = pkcs7_unpad(plain)                # ADDED: our PKCS#7
            hasher.update(plain)
            total += len(plain)
            dst.write(plain)

        if src.read(1):
            raise IntegrityError("trailing data after final chunk")
        if total != file_size:
            raise IntegrityError("file size mismatch")
        actual_hex = hasher.hexdigest()
        integrity.verify_file_digest(expected_digest.hex(), actual_hex)

        return ReceivedFile(hdr["transfer_id"], filename, total, actual_hex,
                            sender_fp if sender_public_key is not None else None)

    def decrypt_transfer_file(self, in_path: str, out_path: str,
                              private_key: rsa.RSAPrivateKey,
                              sender_public_key: rsa.RSAPublicKey | None = None) -> ReceivedFile:
        """FIX 4: plaintext only appears at `out_path` if every check passed.

        The temp file is opened with O_CREAT | O_EXCL and mode 0o600:
        * O_EXCL: fail if it already exists, so an attacker cannot pre-plant
          a symlink at "<out>.partial" and make us write plaintext elsewhere.
        * 0o600: other local users cannot read plaintext while it is written.
        (A stale .partial left by a crash must be removed by an operator.)
        """
        tmp = out_path + ".partial"
        created = False
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
            created = True
            with open(in_path, "rb") as src, os.fdopen(fd, "wb") as dst:
                result = self.decrypt_stream(src, dst, private_key, sender_public_key)
            os.replace(tmp, out_path)
            return result
        except Exception:
            if created and os.path.exists(tmp):
                os.remove(tmp)
            raise

    # ------------------------------------------------------------------
    # ADDED: signed delivery receipt
    # ------------------------------------------------------------------
    @staticmethod
    def make_receipt(received: ReceivedFile, private_key: rsa.RSAPrivateKey,
                     receiver_id: str) -> dict:
        """RSA-PSS receipt; call only after decrypt_stream() succeeded."""
        return rsa_keys.create_delivery_receipt(
            private_key, receiver_id, received.transfer_id,
            received.filename, received.file_size, received.file_sha256)
