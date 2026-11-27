"""Tests that the UPSTREAM AesEncryption base behaves correctly and that our
subclass's fixes/hardening are in effect."""
import unittest

from crypto_pipeline.errors import CryptoPipelineError
from crypto_pipeline.secure_transfer import SecureFileTransfer
from third_party.tasos_aes_encryption import AesEncryption


class TestUpstreamCipher(unittest.TestCase):
    def test_nist_known_answer_through_upstream_cipher(self):
        # NIST SP 800-38A F.2.5 CBC-AES256: upstream _cipher must match.
        key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                            "1f352c073b6108d72d9810a30914dff4")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                           "ae2d8a571e03ac9c9eb76fac45af8e51")
        ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                           "9cfc4e967edb808d679f777bc6702c7d")
        s = SecureFileTransfer()
        self.assertEqual(s._cipher(key, iv).encrypt(pt), ct)

    def test_upstream_cipher_chains_across_calls(self):
        # Our streaming relies on the CBC object keeping state between calls.
        s = SecureFileTransfer()
        key, iv, data = b"K" * 32, b"I" * 16, bytes(range(64))
        c = s._cipher(key, iv)
        self.assertEqual(c.encrypt(data[:32]) + c.encrypt(data[32:]),
                         s._cipher(key, iv).encrypt(data))

    def test_hkdf_key_separation(self):
        s = SecureFileTransfer()
        s.random_key_gen(32, raw=True)
        aes_key, mac_key = s._keys(b"S" * 16, None)
        self.assertEqual((len(aes_key), len(mac_key)), (32, 32))
        self.assertNotEqual(aes_key, mac_key)
        self.assertNotEqual(s._keys(b"T" * 16, None), (aes_key, mac_key))

    def test_upstream_one_shot_still_works(self):
        s = SecureFileTransfer()
        s.random_key_gen()
        self.assertEqual(s.decrypt(s.encrypt(b"hello")), b"hello")


class TestOurFixes(unittest.TestCase):
    def test_upstream_swallows_errors_but_we_raise(self):
        up = AesEncryption("CBC", 256)
        up.base64 = False
        up._error_handler = lambda e: None        # silence upstream's print()
        up.random_key_gen()
        bad = bytearray(up.encrypt(b"secret"))
        bad[20] ^= 1                              # tamper with the ciphertext
        self.assertIsNone(up.decrypt(bytes(bad)))  # upstream: silently None

        ours = SecureFileTransfer()
        ours.set_master_key(up.get_master_key(raw=True), raw=True)
        with self.assertRaises(CryptoPipelineError):  # ours: fails closed
            ours.decrypt(bytes(bad))

    def test_forced_aes256_cbc_and_stronger_pbkdf2(self):
        s = SecureFileTransfer()
        self.assertEqual((s._mode, s._key_len), ("CBC", 32))
        self.assertGreaterEqual(s.key_iterations, 210_000)


if __name__ == "__main__":
    unittest.main()
