"""Shared test fixtures: RSA keys are slow to generate, so make them once."""
from crypto_pipeline import rsa_keys

# 2048-bit keys keep the test suite fast; production default is 3072.
RECEIVER_KEY = rsa_keys.generate_rsa_keypair(2048)
OTHER_KEY = rsa_keys.generate_rsa_keypair(2048)
