"""
crypto_pipeline - Person A's cryptographic pipeline for the CS/CYS 492
Secure File Transfer Gateway, BUILT ON an open-source base.

Upstream (unmodified, MIT License):
    third_party/tasos_aes_encryption/aes_encryption.py
    "AES-Encryption-Classes" by Tasos M Adamopoulos
    https://github.com/tasos-py/AES-Encryption-Classes
    Provides: AES-CBC cipher objects, random IV/salt generation, HKDF key
    derivation into separate AES + HMAC keys, encrypt-then-MAC idea.

Team additions (this package):
    secure_transfer : subclass of the upstream AesEncryption class that adds
                      per-chunk HMAC with sequence numbers, whole-file SHA-256,
                      RSA-OAEP key wrapping and RSA-PSS receipts, and fixes
                      upstream behaviour that is unsafe for our gateway
    padding         : hand-written PKCS#7 used instead of the library's pad()
    integrity       : per-chunk HMAC-SHA256 and SHA-256 helpers
    rsa_keys        : RSA key management, OAEP wrapping, PSS receipts
"""

from .errors import CryptoPipelineError, IntegrityError, PaddingError, ReceiptError

__all__ = ["CryptoPipelineError", "IntegrityError", "PaddingError", "ReceiptError"]
