"""Public-key checks for users and login. See user-keys-writeup.md.

The server only ever handles public keys. It checks that each key is the exact type the
browser should have generated, and verifies ECDSA signatures made in the browser.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537
SIGNATURE_BYTES = 64

# Labels that say what a signature is for. A login signature can never be accepted as a
# registration proof (or, later, a message signature), because the signed bytes differ.
LOGIN_LABEL = "msgboard-login-v1"
REGISTER_LABEL = "msgboard-register-v1"


def check_encryption_key(spki_der: bytes) -> None:
    """Raises ValueError unless this is an RSA-3072 public key with e = 65537."""
    key = _load(spki_der)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("encryption key must be an RSA public key")
    if key.key_size != RSA_KEY_BITS:
        raise ValueError(f"encryption key must be {RSA_KEY_BITS} bits")
    if key.public_numbers().e != RSA_PUBLIC_EXPONENT:
        raise ValueError(f"encryption key must use exponent {RSA_PUBLIC_EXPONENT}")


def check_signing_key(spki_der: bytes) -> None:
    """Raises ValueError unless this is an ECDSA P-256 public key."""
    key = _load(spki_der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("signing key must be an ECDSA P-256 public key")


def login_message(username: str, challenge_b64: str) -> bytes:
    # The username can't contain "\n" and the challenge is fixed length, so these bytes can
    # only be read one way.
    return f"{LOGIN_LABEL}\n{username}\n{challenge_b64}".encode()


def registration_message(username: str, enc_key_b64: str, sign_key_b64: str) -> bytes:
    return f"{REGISTER_LABEL}\n{username}\n{enc_key_b64}\n{sign_key_b64}".encode()


def verify_signature(sign_spki_der: bytes, signature: bytes, data: bytes) -> bool:
    """Verifies a Web Crypto ECDSA P-256 / SHA-256 signature.

    Web Crypto produces the raw 64-byte form (r || s). The cryptography library expects
    DER, so the two halves are re-encoded first.
    """
    if len(signature) != SIGNATURE_BYTES:
        return False
    try:
        key = load_der_public_key(sign_spki_der)
    except ValueError:
        return False
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    try:
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def _load(spki_der: bytes):
    try:
        return load_der_public_key(spki_der)
    except (ValueError, TypeError):
        raise ValueError("not a valid SPKI public key") from None
