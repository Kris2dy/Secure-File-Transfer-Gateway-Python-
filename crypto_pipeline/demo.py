"""
demo.py - narrated walk-through of Person A's crypto pipeline
(upstream AesEncryption class + team extensions in SecureFileTransfer).

Good for the 3-5 minute demo segment of the video. Run:

    python -m crypto_pipeline.demo        (from the repo root)

It (1) generates RSA keys, (2) encrypts a sample file, (3) shows the
header / IV / chunk tags, (4) decrypts and verifies it, (5) produces and
verifies a signed delivery receipt, and (6) shows attacks being
rejected: a flipped bit, reordered chunks, a dropped chunk, a container not
signed by the expected sender, and a forged receipt.
"""

import copy
import io
import json
import os
import struct

from crypto_pipeline import rsa_keys
from crypto_pipeline.errors import CryptoPipelineError
from crypto_pipeline.secure_transfer import RECORD_PREFIX, SecureFileTransfer


def banner(title):
    print("\n" + "=" * 70 + f"\n{title}\n" + "=" * 70)


def split(blob):
    """Split container into header part and list of chunk records."""
    (hlen,) = struct.unpack(">I", blob[5:9])
    header = json.loads(blob[9:9 + hlen])
    pos = 9 + hlen + 32
    prefix, records = blob[:pos], []
    while pos < len(blob):
        _, _, ct_len = RECORD_PREFIX.unpack(blob[pos:pos + RECORD_PREFIX.size])
        end = pos + RECORD_PREFIX.size + ct_len + 32
        records.append(blob[pos:end])
        pos = end
    return header, prefix, records


def main():
    banner("1. RSA key pair for the receiver (storage side)")
    receiver_key = rsa_keys.generate_rsa_keypair()          # 3072-bit
    print("Receiver public key (PEM):")
    print(rsa_keys.public_key_to_pem(receiver_key.public_key()).decode()[:200] + "...")

    banner("2. Sender encrypts a file (upstream AES-256-CBC + our per-chunk HMAC)")
    plaintext = b"CONFIDENTIAL: Q4 budget numbers. " * 300   # ~10 KB
    container = io.BytesIO()
    info = SecureFileTransfer(chunk_size=4096).encrypt_stream(
        io.BytesIO(plaintext), container, "budget.txt", receiver_key.public_key())
    blob = container.getvalue()
    header, prefix, records = split(blob)
    print(f"transfer_id : {info.transfer_id}")
    print(f"file size   : {info.file_size} bytes, chunks: {info.num_chunks}")
    print(f"fresh IV    : {header['iv']}  (random, new every transfer)")
    print(f"HKDF salt   : {header['salt']}  (upstream HKDF -> AES key + HMAC key)")
    print(f"wrapped key : {header['wrapped_key'][:48]}...  (RSA-OAEP)")
    print(f"SHA-256     : {info.file_sha256}  (sealed inside wrapped key)")
    for i, rec in enumerate(records):
        print(f"  chunk {i}: {len(rec) - RECORD_PREFIX.size - 32:5d} B ciphertext, "
              f"HMAC tag {rec[-32:].hex()[:24]}...")

    banner("3. Receiver verifies every tag, decrypts, checks SHA-256")
    out = io.BytesIO()
    got = SecureFileTransfer().decrypt_stream(io.BytesIO(blob), out, receiver_key)
    print("plaintext matches original:", out.getvalue() == plaintext)
    print("receiver's SHA-256        :", got.file_sha256)

    banner("4. Signed delivery receipt (RSA-PSS)")
    receipt = SecureFileTransfer.make_receipt(got, receiver_key, "storage-node-01")
    print(json.dumps(receipt["receipt"], indent=2))
    print("signature:", receipt["signature"][:48] + "...")
    rsa_keys.verify_delivery_receipt(receipt, receiver_key.public_key(),
                                     info.transfer_id, info.file_sha256)
    print("Sender verified receipt: signature valid and digest matches.")

    banner("5. Attacks")
    attacks = {}
    flipped = bytearray(blob)
    flipped[len(prefix) + RECORD_PREFIX.size + 10] ^= 0x01
    attacks["flip one bit of ciphertext"] = bytes(flipped)
    attacks["swap chunk 0 and chunk 1"] = prefix + records[1] + records[0] + b"".join(records[2:])
    attacks["drop the last chunk"] = prefix + b"".join(records[:-1])
    for name, bad in attacks.items():
        try:
            SecureFileTransfer().decrypt_stream(io.BytesIO(bad), io.BytesIO(), receiver_key)
            print(f"[!] {name}: ACCEPTED (should not happen)")
        except CryptoPipelineError as e:
            print(f"[ok] {name}: rejected -> {e}")

    # Origin authentication: anyone with the receiver's PUBLIC key can build
    # a valid container, so a receiver that knows who should be sending
    # requires the sender's RSA-PSS header signature.
    sender_key = rsa_keys.generate_rsa_keypair()
    signed = io.BytesIO()
    SecureFileTransfer().encrypt_stream(io.BytesIO(b"payroll.csv contents"), signed,
                                        "payroll.csv", receiver_key.public_key(),
                                        sender_private_key=sender_key)
    res = SecureFileTransfer().decrypt_stream(io.BytesIO(signed.getvalue()), io.BytesIO(),
                                              receiver_key, sender_key.public_key())
    print(f"[ok] signed by expected sender: accepted (key {res.verified_sender_key_sha256[:16]}...)")
    try:   # the attacker's container from step 2 has no sender signature
        SecureFileTransfer().decrypt_stream(io.BytesIO(blob), io.BytesIO(),
                                            receiver_key, sender_key.public_key())
        print("[!] unsigned container ACCEPTED (should not happen)")
    except CryptoPipelineError as e:
        print(f"[ok] container not signed by expected sender: rejected -> {e}")

    forged = copy.deepcopy(receipt)
    forged["receipt"]["file_sha256"] = "00" * 32
    try:
        rsa_keys.verify_delivery_receipt(forged, receiver_key.public_key(),
                                         info.transfer_id, info.file_sha256)
        print("[!] forged receipt ACCEPTED (should not happen)")
    except CryptoPipelineError as e:
        print(f"[ok] forged receipt: rejected -> {e}")


if __name__ == "__main__":
    main()
