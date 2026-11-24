"""Unit tests for auth_keys.py. Run with:  python -m pytest -v"""

from unittest import mock

import pytest

from gateway.auth_keys import ApiKeyError, ApiKeyManager

SECRET = b"x" * 32


@pytest.fixture
def mgr():
    return ApiKeyManager(SECRET)


def test_valid_key_verifies(mgr):
    token = mgr.issue(["upload"], max_file_size=1000, ttl_seconds=60)
    claims = mgr.verify(token, required_permission="upload", file_size=500)
    assert claims.permissions == frozenset({"upload"})
    assert claims.max_file_size == 1000


def test_wrong_permission_rejected(mgr):
    token = mgr.issue(["upload"], 1000, 60)
    with pytest.raises(ApiKeyError) as e:
        mgr.verify(token, required_permission="download")
    assert e.value.code == "permission_denied"


def test_file_too_large_rejected(mgr):
    token = mgr.issue(["upload"], 1000, 60)
    with pytest.raises(ApiKeyError) as e:
        mgr.verify(token, required_permission="upload", file_size=1001)
    assert e.value.code == "file_too_large"


def test_expired_key_rejected(mgr):
    token = mgr.issue(["upload"], 1000, 60)
    with mock.patch("gateway.auth_keys.time.time", return_value=10**12):
        with pytest.raises(ApiKeyError) as e:
            mgr.verify(token)
    assert e.value.code == "expired"


def test_revoked_key_rejected(mgr):
    token = mgr.issue(["upload"], 1000, 60)
    claims = mgr.verify(token)
    mgr.revoke(claims.key_id)
    with pytest.raises(ApiKeyError) as e:
        mgr.verify(token)
    assert e.value.code == "revoked"


def test_tampered_payload_rejected(mgr):
    token = mgr.issue(["upload"], 1000, 60)
    payload, sig = token.split(".")
    flipped = ("A" if payload[0] != "A" else "B") + payload[1:]
    with pytest.raises(ApiKeyError) as e:
        mgr.verify(f"{flipped}.{sig}")
    assert e.value.code == "bad_signature"


def test_key_from_other_secret_rejected(mgr):
    other = ApiKeyManager(b"y" * 32)
    token = other.issue(["upload"], 1000, 60)
    with pytest.raises(ApiKeyError) as e:
        mgr.verify(token)
    assert e.value.code == "bad_signature"


@pytest.mark.parametrize("junk", ["", "abc", "a.b.c", "....", None])
def test_malformed_rejected(mgr, junk):
    with pytest.raises(ApiKeyError):
        mgr.verify(junk)


def test_revocation_persists(tmp_path):
    f = str(tmp_path / "revoked.json")
    m1 = ApiKeyManager(SECRET, revocation_file=f)
    token = m1.issue(["download"], 1000, 60)
    m1.revoke(m1.verify(token).key_id)
    m2 = ApiKeyManager(SECRET, revocation_file=f)
    with pytest.raises(ApiKeyError) as e:
        m2.verify(token)
    assert e.value.code == "revoked"


def test_short_secret_rejected():
    with pytest.raises(ValueError):
        ApiKeyManager(b"short")
