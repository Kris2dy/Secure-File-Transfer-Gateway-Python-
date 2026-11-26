"""
[TEAM-WRITTEN] This module is original team code (not from upstream).
PKCS#7 padding and unpadding (RFC 5652, section 6.3).

Why padding is needed
---------------------
AES is a *block* cipher: it only encrypts whole 16-byte blocks. CBC mode
therefore needs the plaintext length to be an exact multiple of 16. PKCS#7
appends N bytes, each with the value N, where 1 <= N <= 16:

    "HELLO" (5 bytes)  ->  "HELLO" + 0x0B * 11   (16 bytes total)

If the data is *already* a multiple of 16 we still add a full block of
0x10 bytes. That way the last byte ALWAYS tells the receiver how much to
strip, and unpadding is never ambiguous.

Why we wrote it by hand
-----------------------
PKCS#7 is not a cipher, just a simple length encoding, so implementing it
ourselves is low-risk and lets us show the concept explicitly for the class.
The test suite cross-checks our output against the `cryptography`
library's own PKCS7 implementation to prove they are byte-for-byte equal.
"""

from .errors import PaddingError

# AES always uses a 128-bit (16-byte) block, regardless of key size.
AES_BLOCK_SIZE = 16


def pkcs7_pad(data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    """Return `data` with PKCS#7 padding appended.

    Args:
        data: the plaintext bytes (any length, including 0).
        block_size: cipher block size in bytes (16 for AES).

    Returns:
        bytes whose length is a non-zero multiple of `block_size`.
    """
    if not 1 <= block_size <= 255:
        # A pad byte must fit in a single byte value, so 255 is the max.
        raise ValueError("block_size must be between 1 and 255")

    # Number of bytes needed to reach the next block boundary.
    # When len(data) is already aligned this yields a FULL block (not 0).
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(padded: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    """Strip and validate PKCS#7 padding.

    Every pad byte is checked (not just the last one), so corrupted or
    forged padding is rejected instead of silently returning wrong data.

    The loop below inspects all candidate bytes without returning early.
    In our pipeline the HMAC is verified BEFORE decryption (encrypt-then-MAC),
    so an attacker can never reach this function with tampered ciphertext;
    the uniform-time check is just defence in depth against padding oracles.

    Raises:
        PaddingError: if the input length or padding bytes are invalid.
    """
    if len(padded) == 0 or len(padded) % block_size != 0:
        raise PaddingError("invalid padded length")

    pad_len = padded[-1]

    # Accumulate any mismatch into `bad` instead of bailing out on the first
    # wrong byte. Bitwise OR keeps the work the same for good and bad input.
    bad = 0
    bad |= int(pad_len == 0)              # 0 is never a legal pad value
    bad |= int(pad_len > block_size)      # can't pad more than one block

    # Look at the whole final block; only the last `pad_len` bytes must
    # equal pad_len. The comparison is masked so all 16 bytes are read.
    last_block = padded[-block_size:]
    for i in range(1, block_size + 1):
        in_padding = int(i <= pad_len)
        bad |= in_padding & int(last_block[-i] != pad_len)

    if bad:
        raise PaddingError("invalid padding")

    return padded[:-pad_len]
