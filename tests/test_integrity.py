"""Tests for per-chunk HMAC and SHA-256 (crypto_pipeline/integrity.py)."""
import io
import unittest

from crypto_pipeline import integrity
from crypto_pipeline.errors import IntegrityError


class TestIntegrity(unittest.TestCase):
    def setUp(self):
        self.k = integrity.generate_mac_key()
        self.tid, self.iv = b"T" * 16, b"I" * 16
        self.ct = b"C" * 32
        self.tag = integrity.compute_chunk_tag(self.k, self.tid, self.iv, 0, False, self.ct)

    def test_valid_tag(self):
        integrity.verify_chunk_tag(self.k, self.tid, self.iv, 0, False, self.ct, self.tag)

    def test_each_bound_field_is_checked(self):
        cases = {
            "tampered ciphertext": (self.k, self.tid, self.iv, 0, False, b"D" + self.ct[1:]),
            "wrong sequence #":    (self.k, self.tid, self.iv, 1, False, self.ct),
            "final flag flipped":  (self.k, self.tid, self.iv, 0, True, self.ct),
            "other transfer":      (self.k, b"X" * 16, self.iv, 0, False, self.ct),
            "other IV":            (self.k, self.tid, b"J" * 16, 0, False, self.ct),
            "wrong key":           (integrity.generate_mac_key(), self.tid, self.iv, 0, False, self.ct),
        }
        for name, args in cases.items():
            with self.assertRaises(IntegrityError, msg=name):
                integrity.verify_chunk_tag(*args, self.tag)

    def test_sha256_known_vector(self):
        # FIPS 180-2 test vector for "abc"
        expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.assertEqual(integrity.sha256_bytes(b"abc"), expected)
        self.assertEqual(integrity.sha256_file(io.BytesIO(b"abc"), chunk_size=1), expected)

    def test_digest_compare(self):
        d = integrity.sha256_bytes(b"file")
        integrity.verify_file_digest(d, d)
        with self.assertRaises(IntegrityError):
            integrity.verify_file_digest(d, integrity.sha256_bytes(b"fil3"))


if __name__ == "__main__":
    unittest.main()
