"""End-to-end tests and attack simulations for crypto_pipeline/secure_transfer.py
(the team's extension of the upstream AesEncryption class)."""
import io
import os
import struct
import tempfile
import unittest

from crypto_pipeline import rsa_keys
from crypto_pipeline.errors import CryptoPipelineError, IntegrityError
from crypto_pipeline.secure_transfer import RECORD_PREFIX, SecureFileTransfer
from tests.crypto_helpers import OTHER_KEY, RECEIVER_KEY

CHUNK = 32   # tiny chunks so small test files span several records


def encrypt(data: bytes, chunk=CHUNK):
    out = io.BytesIO()
    info = SecureFileTransfer(chunk_size=chunk).encrypt_stream(
        io.BytesIO(data), out, "t.bin", RECEIVER_KEY.public_key())
    return info, out.getvalue()


def decrypt(blob: bytes, key=RECEIVER_KEY):
    out = io.BytesIO()
    res = SecureFileTransfer().decrypt_stream(io.BytesIO(blob), out, key)
    return res, out.getvalue()


def split(blob: bytes):
    """Split an SFTG2 container into (prefix_with_header, [records])."""
    (hlen,) = struct.unpack(">I", blob[5:9])
    pos = 5 + 4 + hlen + 32
    prefix, records = blob[:pos], []
    while pos < len(blob):
        _, _, ct_len = RECORD_PREFIX.unpack(blob[pos:pos + RECORD_PREFIX.size])
        end = pos + RECORD_PREFIX.size + ct_len + 32
        records.append(blob[pos:end])
        pos = end
    return prefix, records


class TestRoundTrip(unittest.TestCase):
    def test_sizes(self):
        # empty, 1 byte, exactly one block, exactly one chunk, many chunks
        for n in (0, 1, 16, CHUNK, CHUNK * 3, CHUNK * 3 + 7, 5000):
            data = os.urandom(n)
            info, blob = encrypt(data)
            res, plain = decrypt(blob)
            self.assertEqual(plain, data, n)
            self.assertEqual(res.file_sha256, info.file_sha256)

    def test_digest_not_leaked_in_header(self):
        # The SHA-256 is sealed inside the RSA-wrapped block, not in clear.
        info, blob = encrypt(b"secret contents")
        self.assertNotIn(info.file_sha256.encode(), blob)
        self.assertNotIn(bytes.fromhex(info.file_sha256), blob)

    def test_same_file_twice_gives_different_ciphertext(self):
        _, a = encrypt(b"x" * 100)
        _, b = encrypt(b"x" * 100)
        self.assertNotEqual(split(a)[1], split(b)[1])


class TestAttacks(unittest.TestCase):
    def setUp(self):
        self.data = os.urandom(CHUNK * 4 + 5)          # 5 records
        self.info, self.blob = encrypt(self.data)
        self.prefix, self.records = split(self.blob)

    def assertRejected(self, blob, exc=IntegrityError):
        with self.assertRaises(exc):
            decrypt(blob)

    def test_bit_flip_in_ciphertext(self):
        b = bytearray(self.blob)
        b[len(self.prefix) + RECORD_PREFIX.size + 3] ^= 0x01
        self.assertRejected(bytes(b))

    def test_reordered_chunks(self):
        r = self.records
        self.assertRejected(self.prefix + r[1] + r[0] + b"".join(r[2:]))

    def test_dropped_chunk(self):
        r = self.records
        self.assertRejected(self.prefix + r[0] + b"".join(r[2:]))

    def test_truncated_stream(self):
        self.assertRejected(self.prefix + b"".join(self.records[:-1]))

    def test_trailing_garbage(self):
        self.assertRejected(self.blob + b"extra")

    def test_header_tamper(self):
        # Change the declared file size in the header; header HMAC fails.
        b = self.blob.replace(b'"file_size":%d' % len(self.data),
                              b'"file_size":%d' % (len(self.data) + 1))
        self.assertNotEqual(b, self.blob)
        self.assertRejected(b)

    def test_chunk_spliced_from_another_transfer(self):
        _, other = encrypt(os.urandom(len(self.data)))
        _, other_records = split(other)
        r = list(self.records)
        r[2] = other_records[2]
        self.assertRejected(self.prefix + b"".join(r))

    def test_wrong_recipient(self):
        with self.assertRaises(CryptoPipelineError):
            decrypt(self.blob, key=OTHER_KEY)

    def test_not_a_container(self):
        self.assertRejected(b"NOPE!" + self.blob[5:], CryptoPipelineError)


class TestFilesAndReceipt(unittest.TestCase):
    def test_file_roundtrip_and_signed_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            src, enc, dec = (os.path.join(d, n) for n in ("in.txt", "in.sftg", "out.txt"))
            with open(src, "wb") as f:
                f.write(b"quarterly report\n" * 1000)

            info = SecureFileTransfer().encrypt_transfer_file(src, enc, RECEIVER_KEY.public_key())
            got = SecureFileTransfer().decrypt_transfer_file(enc, dec, RECEIVER_KEY)
            with open(src, "rb") as a, open(dec, "rb") as b:
                self.assertEqual(a.read(), b.read())

            # Receiver signs, sender verifies against what it sent.
            receipt = SecureFileTransfer.make_receipt(got, RECEIVER_KEY, "storage-01")
            body = rsa_keys.verify_delivery_receipt(
                receipt, RECEIVER_KEY.public_key(),
                expected_transfer_id=info.transfer_id,
                expected_sha256=info.file_sha256)
            self.assertEqual(body["status"], "verified")

    def test_failed_decrypt_leaves_no_plaintext(self):
        with tempfile.TemporaryDirectory() as d:
            enc, dec = os.path.join(d, "x.sftg"), os.path.join(d, "x.out")
            _, blob = encrypt(os.urandom(200))
            with open(enc, "wb") as f:
                f.write(blob[:-1])                       # truncated by 1 byte
            with self.assertRaises(IntegrityError):
                SecureFileTransfer().decrypt_transfer_file(enc, dec, RECEIVER_KEY)
            self.assertEqual(os.listdir(d), ["x.sftg"])  # no out / .partial


if __name__ == "__main__":
    unittest.main()
