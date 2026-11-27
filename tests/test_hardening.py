"""Tests for the hardening added during the rubric review:
sender signatures, strict header validation (malicious-sender scenarios),
safe filenames, key validation and safe temp files."""
import base64
import io
import json
import os
import struct
import tempfile
import unittest

from crypto_pipeline import integrity, rsa_keys
from crypto_pipeline.errors import CryptoPipelineError, IntegrityError
from crypto_pipeline.secure_transfer import MAGIC, SecureFileTransfer, safe_filename
from tests.crypto_helpers import OTHER_KEY, RECEIVER_KEY

SENDER_KEY = OTHER_KEY          # reuse a fixture key as the sender's signing key
CHUNK = 32


def encrypt(data=b"hello world" * 20, sender=None, name="t.bin"):
    out = io.BytesIO()
    info = SecureFileTransfer(chunk_size=CHUNK).encrypt_stream(
        io.BytesIO(data), out, name, RECEIVER_KEY.public_key(), sender)
    return info, out.getvalue()


def decrypt(blob, sender_pub=None):
    out = io.BytesIO()
    res = SecureFileTransfer().decrypt_stream(io.BytesIO(blob), out, RECEIVER_KEY, sender_pub)
    return res, out.getvalue()


def resign_header(blob, change):
    """Simulate a MALICIOUS SENDER: it legitimately holds the HMAC key (it
    created the transfer), so it can produce a header with a VALID tag but
    hostile values. We recover the key the same way the receiver does."""
    (hlen,) = struct.unpack(">I", blob[5:9])
    hdr = json.loads(blob[9:9 + hlen])
    rest = blob[9 + hlen + 32:]
    tid = bytes.fromhex(hdr["transfer_id"])
    master, _, _ = rsa_keys.unwrap_session_keys(
        RECEIVER_KEY, base64.b64decode(hdr["wrapped_key"]),
        label=tid, enc_key_len=32, mac_key_len=0)
    sft = SecureFileTransfer()
    sft.set_master_key(master, raw=True)
    _, mac_key = sft._keys(base64.b64decode(hdr["salt"]), None)
    change(hdr)
    new = rsa_keys.canonical_json(hdr)
    return MAGIC + struct.pack(">I", len(new)) + new + integrity.compute_header_tag(mac_key, new) + rest


class TestSenderSignature(unittest.TestCase):
    def test_signed_roundtrip(self):
        data = os.urandom(150)
        _, blob = encrypt(data, sender=SENDER_KEY)
        res, plain = decrypt(blob, SENDER_KEY.public_key())
        self.assertEqual(plain, data)
        self.assertEqual(res.verified_sender_key_sha256,
                         rsa_keys.public_key_fingerprint(SENDER_KEY.public_key()))

    def test_unsigned_rejected_when_sender_required(self):
        # An attacker who only knows the receiver's PUBLIC key can build a
        # perfectly valid container, but cannot sign it as the sender.
        _, blob = encrypt()
        with self.assertRaises(IntegrityError):
            decrypt(blob, SENDER_KEY.public_key())

    def test_wrong_sender_rejected(self):
        _, blob = encrypt(sender=SENDER_KEY)
        with self.assertRaises(IntegrityError):
            decrypt(blob, RECEIVER_KEY.public_key())

    def test_signed_container_still_decrypts_without_sender_check(self):
        _, blob = encrypt(b"abc", sender=SENDER_KEY)
        res, plain = decrypt(blob)
        self.assertEqual(plain, b"abc")
        self.assertIsNone(res.verified_sender_key_sha256)   # not claimed as verified


class TestMaliciousSenderHeader(unittest.TestCase):
    def setUp(self):
        _, self.blob = encrypt()

    def assertMalformed(self, change):
        with self.assertRaises(CryptoPipelineError):
            decrypt(resign_header(self.blob, change))

    def test_resign_helper_is_valid(self):
        decrypt(resign_header(self.blob, lambda h: None))   # sanity check

    def test_huge_chunk_size_rejected(self):        # memory-exhaustion DoS
        self.assertMalformed(lambda h: h.update(chunk_size=2**31 - 16))

    def test_bad_iv_length_rejected(self):
        self.assertMalformed(lambda h: h.update(iv="AAAA"))

    def test_chunk_count_mismatch_rejected(self):
        self.assertMalformed(lambda h: h.update(num_chunks=10**9))

    def test_non_integer_fields_rejected(self):
        self.assertMalformed(lambda h: h.update(file_size=True))

    def test_path_traversal_filename_rejected(self):
        self.assertMalformed(lambda h: h.update(filename=".."))

    def test_downgrade_claim_rejected(self):
        self.assertMalformed(lambda h: h.update(cipher="AES-128-ECB"))


class TestSafeFilename(unittest.TestCase):
    def test_strips_directories(self):
        self.assertEqual(safe_filename("../../etc/passwd"), "passwd")
        self.assertEqual(safe_filename("..\\..\\Windows\\evil.dll"), "evil.dll")

    def test_rejects_bad_names(self):
        for bad in ("", ".", "..", "a/", "x\x00y", "line\nbreak", "a" * 300):
            with self.assertRaises(CryptoPipelineError, msg=repr(bad)):
                safe_filename(bad)


class TestKeyChecks(unittest.TestCase):
    def test_encrypt_refuses_non_rsa_recipient(self):
        with self.assertRaises(CryptoPipelineError):
            SecureFileTransfer().encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), "a",
                                                "not a key")


class TestTempFile(unittest.TestCase):
    @unittest.skipIf(os.name != "posix", "POSIX permissions")
    def test_output_is_owner_only_and_preplanted_partial_refused(self):
        with tempfile.TemporaryDirectory() as d:
            enc, dec = os.path.join(d, "x.sftg"), os.path.join(d, "x.out")
            with open(enc, "wb") as f:
                f.write(encrypt(b"secret")[1])
            SecureFileTransfer().decrypt_transfer_file(enc, dec, RECEIVER_KEY)
            self.assertEqual(os.stat(dec).st_mode & 0o077, 0)
            # Attacker pre-plants a symlink where the temp file will go.
            os.remove(dec)
            os.symlink(os.path.join(d, "stolen"), dec + ".partial")
            with self.assertRaises(FileExistsError):
                SecureFileTransfer().decrypt_transfer_file(enc, dec, RECEIVER_KEY)
            self.assertFalse(os.path.exists(os.path.join(d, "stolen")))


if __name__ == "__main__":
    unittest.main()
