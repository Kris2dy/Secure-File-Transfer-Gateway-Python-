"""Tests for PKCS#7 padding (crypto_pipeline/padding.py)."""
import unittest

from cryptography.hazmat.primitives import padding as lib_padding

from crypto_pipeline.errors import PaddingError
from crypto_pipeline.padding import pkcs7_pad, pkcs7_unpad


class TestPkcs7(unittest.TestCase):
    def test_examples_from_rfc(self):
        # 5 bytes -> 11 bytes of 0x0B; 16 bytes -> full extra block of 0x10
        self.assertEqual(pkcs7_pad(b"HELLO"), b"HELLO" + b"\x0b" * 11)
        self.assertEqual(pkcs7_pad(b"A" * 16), b"A" * 16 + b"\x10" * 16)
        self.assertEqual(pkcs7_pad(b""), b"\x10" * 16)

    def test_matches_cryptography_library(self):
        # Our hand-written version must be byte-identical to the vetted one.
        for n in range(0, 50):
            data = bytes(range(n))
            p = lib_padding.PKCS7(128).padder()
            expected = p.update(data) + p.finalize()
            self.assertEqual(pkcs7_pad(data), expected, n)
            self.assertEqual(pkcs7_unpad(expected), data, n)

    def test_rejects_bad_padding(self):
        bad_inputs = [
            b"",                                 # empty
            b"A" * 15,                           # not block aligned
            b"A" * 15 + b"\x00",                 # pad value 0
            b"A" * 15 + b"\x11",                 # pad value > 16
            b"A" * 13 + b"\x03\x02\x03",         # inconsistent pad bytes
            b"A" * 12 + b"\x04\x04\x05\x04",
        ]
        for bad in bad_inputs:
            with self.assertRaises(PaddingError, msg=bad):
                pkcs7_unpad(bad)


if __name__ == "__main__":
    unittest.main()
