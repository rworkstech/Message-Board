"""Shared test helpers: keys made with the cryptography library, signed the way Web Crypto
signs, plus one valid encrypted message."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def raw_sign(private_key, data: bytes) -> bytes:
    """Sign like Web Crypto: ECDSA P-256 / SHA-256, returned as raw r || s."""
    r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# RSA-3072 generation is slow, so the whole test run shares one key.
RSA_SPKI = spki(rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key())

# The fields of one valid StoredMessage.
GOOD_MESSAGE = dict(
    version=1,
    kdf="PBKDF2-SHA256",
    iterations=600_000,
    salt=b"\x01" * 16,
    iv=b"\x02" * 12,
    ciphertext=b"\x03" * 32,
)
