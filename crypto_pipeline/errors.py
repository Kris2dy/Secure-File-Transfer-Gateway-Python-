"""
[TEAM-WRITTEN] This module is original team code (not from upstream).
Exception types used across the crypto pipeline.

Security note: error messages deliberately stay vague ("integrity check
failed") instead of saying *which* check failed (bad tag vs. bad padding vs.
bad length). Detailed error messages are what make padding-oracle attacks on
CBC possible, so we never tell a remote party more than "rejected".
"""


class CryptoPipelineError(Exception):
    """Base class for every error raised by this package."""


class PaddingError(CryptoPipelineError):
    """PKCS#7 padding was malformed."""


class IntegrityError(CryptoPipelineError):
    """An HMAC tag, sequence number, or SHA-256 digest did not verify."""


class ReceiptError(CryptoPipelineError):
    """A signed delivery receipt was invalid or did not match the transfer."""
