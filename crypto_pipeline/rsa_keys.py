"""
[TEAM-WRITTEN] This module is original team code (not from upstream).
RSA: key management, session-key wrapping (OAEP) and signed delivery
receipts (PSS).

Hybrid encryption ("key wrapping")
----------------------------------
RSA is slow and can only encrypt a few hundred bytes, so we never RSA-encrypt
the file. Instead:

  1. The sender generates random session keys (AES key + HMAC key).
  2. The sender encrypts ("wraps") those 64 bytes with the RECEIVER's RSA
     public key.
  3. Only the receiver's private key can unwrap them, then fast symmetric
     crypto (AES-CBC + HMAC) protects the actual file.

This is the same design used by TLS (pre-1.3 RSA key exchange), PGP and S/MIME.

Why OAEP and not "textbook" RSA or PKCS#1 v1.5
----------------------------------------------
* Textbook RSA (m^e mod n) is deterministic and malleable: identical keys
  give identical ciphertexts and an attacker can multiply ciphertexts.
* PKCS#1 v1.5 encryption padding is vulnerable to Bleichenbacher's
  adaptive chosen-ciphertext "million message" attack (1998, and ROBOT 2017).
* OAEP (Optimal Asymmetric Encryption Padding) adds randomness and is
  provably IND-CCA2 secure in the random-oracle model. We use SHA-256 for
  both the OAEP hash and MGF1.

We also pass the transfer_id as the OAEP *label*. The label is
authenticated by OAEP, so a wrapped key lifted from one transfer cannot be
replayed inside a different transfer header.

Why PSS for signatures
----------------------
RSA-PSS (Probabilistic Signature Scheme) uses a random salt and has a
tight security proof, unlike PKCS#1 v1.5 signatures. It is the scheme
TLS 1.3 requires for RSA signatures.

Delivery receipts (non-repudiation)
-----------------------------------
After the receiver has verified every chunk tag AND the whole-file SHA-256,
it signs a receipt with its OWN private key saying "I, receiver X, got
transfer T, file F, size S, with SHA-256 D, at time Z". The sender verifies
it with the receiver's public key. Because only the receiver holds that
private key, the receiver cannot later deny receiving the exact file.
(An HMAC could not give this property: both sides share the HMAC key, so
either side could have produced the tag.)

Key size: 3072-bit RSA gives ~128-bit security (NIST SP 800-57), matching
AES and SHA-256. 2048-bit is still accepted until 2030 and is also allowed.
"""

import base64
import json
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errors import CryptoPipelineError, ReceiptError

DEFAULT_RSA_BITS = 3072
MIN_RSA_BITS = 2048         # NIST SP 800-57: below 2048 is no longer acceptable
PUBLIC_EXPONENT = 65537     # standard choice: fast and safe


def require_rsa_key(key, *, private: bool = False):
    """INPUT VALIDATION for keys that come from outside (PEM files, a key
    directory, a teammate's code). Rejects non-RSA keys (e.g. an EC or DSA
    key would make OAEP/PSS calls fail in confusing ways) and RSA keys that
    are too short to be safe. Returns the key so calls can be chained."""
    wanted = rsa.RSAPrivateKey if private else rsa.RSAPublicKey
    if not isinstance(key, wanted):
        raise CryptoPipelineError("expected an RSA %s key" % ("private" if private else "public"))
    if key.key_size < MIN_RSA_BITS:
        raise CryptoPipelineError("RSA key too small (%d bits, need >= %d)"
                                  % (key.key_size, MIN_RSA_BITS))
    return key


def public_key_fingerprint(key: rsa.RSAPublicKey) -> str:
    """SHA-256 of the DER-encoded public key. Lets a header say WHICH key
    signed it, so a receiver can match it against the key it expects."""
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()


# --------------------------------------------------------------------------
# Key generation and PEM storage
# --------------------------------------------------------------------------

def generate_rsa_keypair(bits: int = DEFAULT_RSA_BITS) -> rsa.RSAPrivateKey:
    """Generate an RSA private key (the public key is `key.public_key()`)."""
    if bits < MIN_RSA_BITS:
        raise ValueError("RSA keys below 2048 bits are not allowed")
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)


def private_key_to_pem(key: rsa.RSAPrivateKey, password: bytes | None = None) -> bytes:
    """Serialise a private key to PEM (PKCS#8).

    If a password is supplied the key file is encrypted at rest (the library
    uses a strong KDF + AES). Without a password the PEM is plaintext and
    must be protected by file permissions.
    """
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, enc)


def public_key_to_pem(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def load_private_key(pem: bytes, password: bytes | None = None) -> rsa.RSAPrivateKey:
    """Load a PEM private key and check it is RSA and >= 2048 bits."""
    return require_rsa_key(serialization.load_pem_private_key(pem, password=password),
                           private=True)


def load_public_key(pem: bytes) -> rsa.RSAPublicKey:
    """Load a PEM public key and check it is RSA and >= 2048 bits."""
    return require_rsa_key(serialization.load_pem_public_key(pem))


# --------------------------------------------------------------------------
# Session-key wrapping with RSA-OAEP
# --------------------------------------------------------------------------

def _oaep(label: bytes | None) -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=label)


def wrap_session_keys(recipient_public_key: rsa.RSAPublicKey,
                      enc_key: bytes, mac_key: bytes,
                      extra: bytes = b"",
                      label: bytes | None = None) -> bytes:
    """Encrypt (wrap) AES key || HMAC key || extra under the recipient's
    public key.

    `extra` lets the pipeline also seal the sender's 32-byte whole-file
    SHA-256 digest inside the wrapped block, so the file's fingerprint is
    never visible in clear text on the storage server (an unprotected
    digest would let anyone confirm "this ciphertext is file X").

    96 bytes fits easily: OAEP-SHA256 with a 3072-bit key can hold up to
    384 - 2*32 - 2 = 318 bytes (190 bytes for a 2048-bit key).
    """
    return recipient_public_key.encrypt(enc_key + mac_key + extra, _oaep(label))


def unwrap_session_keys(recipient_private_key: rsa.RSAPrivateKey,
                        wrapped: bytes, label: bytes | None = None,
                        enc_key_len: int = 32,
                        mac_key_len: int = 32) -> tuple[bytes, bytes, bytes]:
    """Decrypt the wrapped block. Returns (enc_key, mac_key, extra).

    Any failure (wrong private key, tampered blob, wrong label) produces the
    same generic error, so the caller cannot be used as a decryption oracle.
    """
    try:
        raw = recipient_private_key.decrypt(wrapped, _oaep(label))
    except ValueError:
        raise CryptoPipelineError("session key unwrap failed") from None
    if len(raw) < enc_key_len + mac_key_len:
        raise CryptoPipelineError("session key unwrap failed")
    enc_key = raw[:enc_key_len]
    mac_key = raw[enc_key_len:enc_key_len + mac_key_len]
    return enc_key, mac_key, raw[enc_key_len + mac_key_len:]


# --------------------------------------------------------------------------
# RSA-PSS signatures and delivery receipts
# --------------------------------------------------------------------------

def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                       salt_length=padding.PSS.MAX_LENGTH)


def sign(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """RSA-PSS-SHA256 signature over `data`."""
    return private_key.sign(data, _pss(), hashes.SHA256())


def verify(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """Return True if the signature is valid, False otherwise."""
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def canonical_json(obj: dict) -> bytes:
    """Deterministic JSON encoding (sorted keys, no spaces).

    A signature is over BYTES, so signer and verifier must serialise the
    receipt identically. Sorting keys removes any dict-ordering ambiguity.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_delivery_receipt(receiver_private_key: rsa.RSAPrivateKey,
                            receiver_id: str, transfer_id: str,
                            filename: str, file_size: int,
                            file_sha256: str) -> dict:
    """Build and sign a delivery receipt. Call ONLY after the file has been
    fully verified, otherwise the receiver would be vouching for bad data.

    Returns a JSON-serialisable dict: {"receipt": {...}, "signature": b64}.
    """
    body = {
        "type": "sftg-delivery-receipt",
        "version": 1,
        "transfer_id": transfer_id,
        "receiver_id": receiver_id,
        "filename": filename,
        "file_size": file_size,
        "file_sha256": file_sha256,
        "status": "verified",
        # Timestamp lets the sender see WHEN delivery happened.
        "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    sig = sign(receiver_private_key, canonical_json(body))
    return {"receipt": body, "signature": base64.b64encode(sig).decode("ascii")}


def verify_delivery_receipt(signed_receipt: dict,
                            receiver_public_key: rsa.RSAPublicKey,
                            expected_transfer_id: str,
                            expected_sha256: str,
                            expected_receiver_id: str | None = None) -> dict:
    """Check the receipt signature AND that it matches what we sent.

    A valid signature alone is not enough: an attacker could replay an old,
    genuinely signed receipt for a different file. So we also compare the
    transfer_id and SHA-256 digest with the values the sender recorded.
    These two are REQUIRED arguments (secure by default): an earlier version
    made them optional, which meant a caller who forgot them would accept a
    replayed receipt without noticing.

    Returns the receipt body on success; raises ReceiptError otherwise.
    """
    try:
        body = signed_receipt["receipt"]
        sig = base64.b64decode(signed_receipt["signature"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise ReceiptError("malformed receipt") from None
    if not isinstance(body, dict):
        raise ReceiptError("malformed receipt")

    if not verify(receiver_public_key, canonical_json(body), sig):
        raise ReceiptError("receipt signature invalid")
    if body.get("type") != "sftg-delivery-receipt" or body.get("status") != "verified":
        raise ReceiptError("not a verified delivery receipt")
    if body.get("transfer_id") != expected_transfer_id:
        raise ReceiptError("receipt is for a different transfer")
    if body.get("file_sha256") != expected_sha256:
        raise ReceiptError("receipt digest does not match the file that was sent")
    if expected_receiver_id is not None and body.get("receiver_id") != expected_receiver_id:
        raise ReceiptError("receipt was issued by a different receiver")
    return body
