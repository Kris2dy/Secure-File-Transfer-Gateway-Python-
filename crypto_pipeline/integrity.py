"""
[TEAM-WRITTEN] This module is original team code (not from upstream).
Integrity layer: per-chunk HMAC-SHA256 tags and a whole-file SHA-256 digest.

Two different tools for two different questions
-----------------------------------------------
* HMAC-SHA256 (keyed)   -> "Was THIS chunk created by someone holding the
                            session MAC key, and is it in the right place?"
* SHA-256 (unkeyed)     -> "Is the file I rebuilt bit-for-bit the file the
                            sender started with?" (end-to-end check, and the
                            value that goes into the signed delivery receipt)

A plain hash alone cannot provide authenticity: an attacker who changes the
data can simply recompute the hash. HMAC mixes in a secret key, so only key
holders can produce a valid tag.

Encrypt-then-MAC
----------------
We MAC the *ciphertext*, and the receiver checks the tag BEFORE decrypting.
This is the ordering proven secure by Bellare & Namprempre (2000) and the
one recommended for CBC (RFC 7366 for TLS). It means tampered ciphertext is
thrown away before it ever reaches the CBC decryptor or the PKCS#7 unpadder,
which shuts down padding-oracle attacks (Vaudenay 2002).

What each tag covers (the "authenticated data")
-----------------------------------------------
    tag = HMAC-SHA256(mac_key,
              "SFTG-CHUNK-v1" || transfer_id || iv ||
              seq (8 bytes)   || is_final (1 byte) ||
              len(ct) (4 bytes) || ciphertext)

* transfer_id + iv : a chunk from transfer A cannot be spliced into transfer B
* seq              : chunks cannot be reordered, replayed or dropped
* is_final         : an attacker cannot truncate the file by cutting the stream
                     early, because only the real last chunk carries is_final=1
* length prefix    : unambiguous encoding of the variable-length field
* domain label     : tags for chunks can never be confused with the header tag

Constant-time comparison
------------------------
Tags are compared with `hmac.compare_digest`, which takes the same time no
matter where the first differing byte is. A normal `==` returns as soon as a
byte differs, and that timing difference can let an attacker guess a valid
tag one byte at a time.
"""

import hashlib
import hmac
import secrets
import struct
from typing import BinaryIO

from .errors import IntegrityError

MAC_KEY_SIZE = 32          # 256-bit HMAC key (matches SHA-256 output size)
TAG_SIZE = 32              # HMAC-SHA256 output length in bytes
CHUNK_LABEL = b"SFTG-CHUNK-v1"
HEADER_LABEL = b"SFTG-HEADER-v1"


def generate_mac_key() -> bytes:
    """New random HMAC key. Kept SEPARATE from the AES key (key separation:
    never use the same key for two different algorithms)."""
    return secrets.token_bytes(MAC_KEY_SIZE)


# --------------------------------------------------------------------------
# Per-chunk HMAC
# --------------------------------------------------------------------------

def _chunk_mac_input(transfer_id: bytes, iv: bytes, seq: int,
                     is_final: bool, ciphertext: bytes) -> bytes:
    """Build the exact byte string that the chunk HMAC covers.

    struct format ">QBI": big-endian uint64 seq, uint8 final flag,
    uint32 ciphertext length. Fixed-width fields make the encoding
    unambiguous (no two different inputs serialise to the same bytes).
    """
    return (CHUNK_LABEL + transfer_id + iv
            + struct.pack(">QBI", seq, 1 if is_final else 0, len(ciphertext))
            + ciphertext)


def compute_chunk_tag(mac_key: bytes, transfer_id: bytes, iv: bytes,
                      seq: int, is_final: bool, ciphertext: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag for one encrypted chunk."""
    data = _chunk_mac_input(transfer_id, iv, seq, is_final, ciphertext)
    return hmac.new(mac_key, data, hashlib.sha256).digest()


def verify_chunk_tag(mac_key: bytes, transfer_id: bytes, iv: bytes,
                     seq: int, is_final: bool, ciphertext: bytes,
                     tag: bytes) -> None:
    """Recompute the tag and compare in constant time.

    Raises IntegrityError on mismatch. Note that the RECEIVER supplies `seq`
    from its own counter, not from the packet, so an out-of-order chunk is
    authenticated against the wrong sequence number and fails.
    """
    expected = compute_chunk_tag(mac_key, transfer_id, iv, seq, is_final, ciphertext)
    if not hmac.compare_digest(expected, tag):
        raise IntegrityError("chunk integrity check failed")


# --------------------------------------------------------------------------
# Header HMAC (protects IV, sizes, digest, wrapped key, ... in the header)
# --------------------------------------------------------------------------

def compute_header_tag(mac_key: bytes, header_bytes: bytes) -> bytes:
    """HMAC over the canonical header bytes, with its own domain label."""
    return hmac.new(mac_key, HEADER_LABEL + header_bytes, hashlib.sha256).digest()


def verify_header_tag(mac_key: bytes, header_bytes: bytes, tag: bytes) -> None:
    if not hmac.compare_digest(compute_header_tag(mac_key, header_bytes), tag):
        raise IntegrityError("header integrity check failed")


# --------------------------------------------------------------------------
# Whole-file SHA-256
# --------------------------------------------------------------------------

def sha256_file(fileobj: BinaryIO, chunk_size: int = 64 * 1024) -> str:
    """Stream a file through SHA-256 and return the hex digest.

    Reading in chunks keeps memory use constant for very large files.
    """
    h = hashlib.sha256()
    for block in iter(lambda: fileobj.read(chunk_size), b""):
        h.update(block)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """SHA-256 hex digest of an in-memory byte string."""
    return hashlib.sha256(data).hexdigest()


def verify_file_digest(expected_hex: str, actual_hex: str) -> None:
    """Compare two hex digests in constant time; raise IntegrityError if
    the reassembled file does not match what the sender hashed."""
    if not hmac.compare_digest(expected_hex.encode(), actual_hex.encode()):
        raise IntegrityError("whole-file SHA-256 verification failed")
