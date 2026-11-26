"""Tests for RSA-OAEP key wrapping and RSA-PSS receipts (rsa_keys.py)."""
import copy
import unittest

from crypto_pipeline import rsa_keys
from crypto_pipeline.errors import CryptoPipelineError, ReceiptError
from tests.crypto_helpers import OTHER_KEY, RECEIVER_KEY


class TestKeyWrap(unittest.TestCase):
    def test_wrap_unwrap(self):
        e, m, extra = b"E" * 32, b"M" * 32, b"D" * 32
        blob = rsa_keys.wrap_session_keys(RECEIVER_KEY.public_key(), e, m, extra, label=b"t1")
        self.assertEqual(rsa_keys.unwrap_session_keys(RECEIVER_KEY, blob, label=b"t1"),
                         (e, m, extra))

    def test_oaep_is_randomised(self):
        pub = RECEIVER_KEY.public_key()
        a = rsa_keys.wrap_session_keys(pub, b"E" * 32, b"M" * 32)
        b = rsa_keys.wrap_session_keys(pub, b"E" * 32, b"M" * 32)
        self.assertNotEqual(a, b)

    def test_wrong_key_or_label_fails(self):
        blob = rsa_keys.wrap_session_keys(RECEIVER_KEY.public_key(), b"E" * 32, b"M" * 32, label=b"t1")
        with self.assertRaises(CryptoPipelineError):
            rsa_keys.unwrap_session_keys(OTHER_KEY, blob, label=b"t1")
        with self.assertRaises(CryptoPipelineError):
            rsa_keys.unwrap_session_keys(RECEIVER_KEY, blob, label=b"t2")

    def test_pem_roundtrip_with_password(self):
        pem = rsa_keys.private_key_to_pem(RECEIVER_KEY, password=b"pw")
        self.assertIn(b"ENCRYPTED", pem)
        loaded = rsa_keys.load_private_key(pem, password=b"pw")
        self.assertEqual(loaded.private_numbers(), RECEIVER_KEY.private_numbers())


class TestReceipts(unittest.TestCase):
    def setUp(self):
        self.r = rsa_keys.create_delivery_receipt(
            RECEIVER_KEY, "bob", "abc123", "a.txt", 5, "ff" * 32)

    def test_valid_receipt(self):
        body = rsa_keys.verify_delivery_receipt(
            self.r, RECEIVER_KEY.public_key(), "abc123", "ff" * 32)
        self.assertEqual(body["receiver_id"], "bob")

    def test_tampered_receipt(self):
        forged = copy.deepcopy(self.r)
        forged["receipt"]["file_size"] = 6
        with self.assertRaises(ReceiptError):
            rsa_keys.verify_delivery_receipt(forged, RECEIVER_KEY.public_key(),
                                             "abc123", "ff" * 32)

    def test_wrong_signer(self):
        with self.assertRaises(ReceiptError):
            rsa_keys.verify_delivery_receipt(self.r, OTHER_KEY.public_key(),
                                             "abc123", "ff" * 32)

    def test_replayed_receipt_for_other_file(self):
        with self.assertRaises(ReceiptError):
            rsa_keys.verify_delivery_receipt(self.r, RECEIVER_KEY.public_key(),
                                             expected_transfer_id="abc123",
                                             expected_sha256="00" * 32)
        with self.assertRaises(ReceiptError):
            rsa_keys.verify_delivery_receipt(self.r, RECEIVER_KEY.public_key(),
                                             expected_transfer_id="other",
                                             expected_sha256="ff" * 32)

    def test_receipt_from_wrong_receiver_id(self):
        with self.assertRaises(ReceiptError):
            rsa_keys.verify_delivery_receipt(self.r, RECEIVER_KEY.public_key(),
                                             "abc123", "ff" * 32,
                                             expected_receiver_id="mallory")


class TestKeyValidation(unittest.TestCase):
    def test_rejects_small_rsa_key(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        with self.assertRaises(CryptoPipelineError):
            rsa_keys.load_public_key(rsa_keys.public_key_to_pem(weak.public_key()))

    def test_rejects_non_rsa_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(CryptoPipelineError):
            rsa_keys.load_public_key(ec_pem)


if __name__ == "__main__":
    unittest.main()
