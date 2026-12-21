import pytest

from jose import jwk
from jose.constants import ALGORITHMS

# Example key and expected thumbprint from RFC 7638, section 3.1.
RFC7638_RSA_KEY = {
    "kty": "RSA",
    "n": (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECP"
        "ebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY"
        "368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0f"
        "M4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    ),
    "e": "AQAB",
    "alg": "RS256",
}
RFC7638_RSA_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_rsa_thumbprint_matches_rfc7638():
    key = jwk.construct(RFC7638_RSA_KEY)
    assert key.thumbprint() == RFC7638_RSA_THUMBPRINT


def test_hmac_thumbprint_uses_required_members_only():
    key = jwk.construct({"kty": "oct", "k": "c2VjcmV0"}, algorithm=ALGORITHMS.HS256)
    # SHA-256 over {"k":"c2VjcmV0","kty":"oct"}
    import base64
    import hashlib

    expected = base64.urlsafe_b64encode(
        hashlib.sha256(b'{"k":"c2VjcmV0","kty":"oct"}').digest()
    ).rstrip(b"=").decode()
    assert key.thumbprint() == expected


def test_thumbprint_unsupported_hash():
    key = jwk.construct(RFC7638_RSA_KEY)
    with pytest.raises(ValueError):
        key.thumbprint("not-a-hash")
