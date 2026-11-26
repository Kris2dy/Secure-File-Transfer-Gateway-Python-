"""Encrypted storage backend: where Person B's gateway meets Person A's
crypto pipeline.

Replaces the plaintext LocalStorage stand-in in gateway_server.py. Every file
the gateway accepts is written to disk ONLY as an SFTG2 container produced by
crypto_pipeline.secure_transfer.SecureFileTransfer:

    save()  plaintext --AES-256-CBC + per-chunk HMAC + RSA-OAEP key wrap-->
            <root>/<normal|sensitive>/<name>.sftg
            then read back + fully verified, and an RSA-PSS delivery
            receipt is signed over the transfer id and SHA-256.
    find()  container --check gateway signature, verify every HMAC tag,
            decrypt, check whole-file SHA-256--> plaintext (in memory only)

Two RSA keys, kept apart on purpose (one key = one job):
  * storage key  - RSA-OAEP: wraps each file's AES/HMAC master key, and
                   signs delivery receipts ("storage-01 has verified this").
  * signing key  - RSA-PSS: the gateway signs every container header it
                   writes. find() demands this signature, so a container
                   dropped into storage_data/ by anyone who does not hold the
                   gateway's key (e.g. someone with only disk access, who can
                   encrypt to the public storage key) is rejected.

Plaintext never touches the disk: encryption reads from memory and
decryption writes to memory. The upload size cap (10 MiB) keeps that bounded.

Written by Person A (Shania) for the integration step. AI use: drafted with
Claude (Anthropic); see docs/crypto_pipeline/AI_USE_AND_SOURCES.md.
"""
import io
import os
from dataclasses import dataclass
from pathlib import Path

from crypto_pipeline import rsa_keys
from crypto_pipeline.errors import CryptoPipelineError, IntegrityError
from crypto_pipeline.secure_transfer import SecureFileTransfer

RECEIVER_ID = "storage-01"          # name that appears in delivery receipts
CONTAINER_SUFFIX = ".sftg"
_SUBDIRS = ("sensitive", "normal")  # lookup order: sensitive wins


def load_or_create_private_key(path, bits: int = rsa_keys.DEFAULT_RSA_BITS):
    """Load an RSA private key from secrets/, or create one on first run.

    The file is created with mode 0600 and O_EXCL (never follows or
    overwrites an existing file). Like server_secret.key it is not
    password-protected: the secrets/ folder must stay git-ignored and
    readable only by the gateway account (see the write-up, W-list).
    """
    path = Path(path)
    if path.exists():
        return rsa_keys.load_private_key(path.read_bytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = rsa_keys.generate_rsa_keypair(bits)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(rsa_keys.private_key_to_pem(key))
    return key


@dataclass
class StoredFile:
    """What save() reports back to the gateway (and on to the client)."""
    transfer_id: str
    file_sha256: str
    size: int
    receipt: dict   # RSA-PSS signed delivery receipt from rsa_keys


class EncryptedLocalStorage:
    """Drop-in replacement for the old LocalStorage (same root layout,
    same save/find names), but encrypted and integrity-checked at rest."""

    def __init__(self, root, storage_key=None, signing_key=None):
        # Keys default to throw-away ones so the class can be built on its
        # own in tests; build_state() always passes the persistent keys.
        self.root = Path(root)
        self.storage_key = storage_key or rsa_keys.generate_rsa_keypair()
        self.signing_key = signing_key or rsa_keys.generate_rsa_keypair()
        rsa_keys.require_rsa_key(self.storage_key, private=True)
        rsa_keys.require_rsa_key(self.signing_key, private=True)
        for sub in _SUBDIRS:
            (self.root / sub).mkdir(parents=True, exist_ok=True)

    # ---------- helpers ----------
    @property
    def receipt_public_key(self):
        """Public key a client uses to check delivery receipts."""
        return self.storage_key.public_key()

    def _path(self, sub: str, name: str) -> Path:
        # `name` was already checked against NAME_RE by the gateway, so it
        # cannot contain "/" or "..". The suffix also means a stored file
        # can never be confused with the plaintext name.
        return self.root / sub / (name + CONTAINER_SUFFIX)

    def locate(self, name: str):
        """Return True (sensitive), False (normal) or None (missing).

        Lets the gateway enforce 2FA BEFORE any decryption work is done,
        so an unauthenticated request never causes plaintext to be produced.
        """
        for sub in _SUBDIRS:
            if self._path(sub, name).is_file():
                return sub == "sensitive"
        return None

    def _decrypt(self, path: Path, expected_name: str):
        """Verify + decrypt one container into memory."""
        out = io.BytesIO()
        with open(path, "rb") as src:
            got = SecureFileTransfer().decrypt_stream(
                src, out, self.storage_key,
                sender_public_key=self.signing_key.public_key())
        # The filename is inside the MAC'd + signed header. Checking it
        # stops a "swap" attack: renaming payroll.sftg to notes.sftg on
        # disk would otherwise serve payroll under the name notes.
        if got.filename != expected_name:
            raise IntegrityError("stored container belongs to a different file")
        return out.getvalue(), got

    # ---------- API used by gateway_server ----------
    def save(self, name: str, data: bytes, sensitive: bool) -> StoredFile:
        sub = "sensitive" if sensitive else "normal"
        final = self._path(sub, name)
        tmp = final.with_name(final.name + ".tmp")

        # 1. Encrypt for the storage key, signed by the gateway key.
        #    O_EXCL temp file + os.replace: readers never see half a file.
        # The server is single-threaded, so a leftover .tmp can only be from
        # a crash; remove it (unlink does not follow symlinks) first.
        if os.path.lexists(tmp):
            os.remove(tmp)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as dst:
                SecureFileTransfer().encrypt_stream(
                    io.BytesIO(data), dst, name, self.storage_key.public_key(),
                    sender_private_key=self.signing_key)
            # 2. Read it back through the full verify path BEFORE accepting.
            #    A receipt must only vouch for data we proved is intact.
            _, got = self._decrypt(tmp, name)
            os.replace(tmp, final)
        except BaseException:
            if os.path.lexists(tmp):
                os.remove(tmp)
            raise

        # 3. One copy per name: drop a same-named file in the other folder,
        #    so a re-upload cannot leave an old copy that find() prefers.
        other = self._path("normal" if sensitive else "sensitive", name)
        if other.exists():
            os.remove(other)

        receipt = SecureFileTransfer.make_receipt(got, self.storage_key, RECEIVER_ID)
        return StoredFile(got.transfer_id, got.file_sha256, got.file_size, receipt)

    def find(self, name: str):
        """Return (plaintext, sensitive) or None. Raises CryptoPipelineError
        if the stored container fails ANY check (tampered, swapped,
        truncated, not signed by this gateway)."""
        sensitive = self.locate(name)
        if sensitive is None:
            return None
        path = self._path("sensitive" if sensitive else "normal", name)
        data, _ = self._decrypt(path, name)
        return data, sensitive


__all__ = ["EncryptedLocalStorage", "StoredFile", "RECEIVER_ID",
           "load_or_create_private_key", "CryptoPipelineError"]
