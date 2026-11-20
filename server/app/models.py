"""Request/response shapes and input validation.

The server never decrypts anything, but it still rejects input that is the wrong
shape, the wrong size, or uses characters it doesn't expect.
"""

import base64
import binascii
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

# ---- Limits (keep in sync with server/db/init/01-init.sh and src/crypto.js) ----
INDEX_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
INDEX_MAX_LEN = 64

SALT_BYTES = 16
IV_BYTES = 12
GCM_TAG_BYTES = 16
CT_MIN_BYTES = GCM_TAG_BYTES  # an empty plaintext still produces the 16-byte tag
CT_MAX_BYTES = 64 * 1024  # 64 KiB of decoded cipher text

MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000  # same cap the browser enforces on decrypt

MAX_BODY_BYTES = 100_000  # whole HTTP request body


def _b64_max_len(n_bytes: int) -> int:
    return 4 * ((n_bytes + 2) // 3)


_B64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")


def _strict_b64decode(value: str) -> bytes:
    if not _B64_RE.fullmatch(value) or len(value) % 4 != 0:
        raise ValueError("must be standard Base64")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("must be standard Base64") from None


def _b64_bytes(min_bytes: int, max_bytes: int):
    """A Base64 string field whose decoded length must be within [min_bytes, max_bytes]."""

    def check(value: str) -> str:
        raw = _strict_b64decode(value)
        if not (min_bytes <= len(raw) <= max_bytes):
            if min_bytes == max_bytes:
                raise ValueError(f"must decode to exactly {min_bytes} bytes")
            raise ValueError(f"must decode to between {min_bytes} and {max_bytes} bytes")
        return value

    # max_length is checked before decoding, so huge strings are rejected cheaply.
    return Annotated[
        str,
        StringConstraints(strict=True, max_length=_b64_max_len(max_bytes)),
        AfterValidator(check),
    ]


MessageIndex = Annotated[str, StringConstraints(strict=True, pattern=INDEX_PATTERN)]


class EncryptedMessage(BaseModel):
    """Exactly the JSON produced by encryptMessage() in src/crypto.js."""

    model_config = ConfigDict(extra="forbid", strict=True)

    v: Literal[1]
    kdf: Literal["PBKDF2-SHA256"]
    iter: int = Field(ge=MIN_ITERATIONS, le=MAX_ITERATIONS)
    salt: _b64_bytes(SALT_BYTES, SALT_BYTES)
    iv: _b64_bytes(IV_BYTES, IV_BYTES)
    ct: _b64_bytes(CT_MIN_BYTES, CT_MAX_BYTES)

    def salt_bytes(self) -> bytes:
        return base64.b64decode(self.salt)

    def iv_bytes(self) -> bytes:
        return base64.b64decode(self.iv)

    def ct_bytes(self) -> bytes:
        return base64.b64decode(self.ct)


class CreateMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    # Optional: if missing or null, the server generates a random index.
    index: MessageIndex | None = None
    message: EncryptedMessage


class MessageResponse(BaseModel):
    index: str
    message: EncryptedMessage


class CreatedResponse(BaseModel):
    index: str


# ---------------------------------------------------------------------------
# Users and login (see user-keys-writeup.md)
# ---------------------------------------------------------------------------

# Checked on the name as typed (ASCII only, either case), then lowercased, so "Alice" and
# "alice" are the same user. Checking before lowercasing matters: some non-ASCII characters
# lowercase to ASCII ones (the Kelvin sign "K" becomes "k").
USERNAME_INPUT_PATTERN = r"^[A-Za-z][A-Za-z0-9_-]{2,31}$"
USERNAME_MAX_LEN = 32

# Exact DER sizes of the SubjectPublicKeyInfo that Web Crypto exports.
RSA_SPKI_BYTES = 422  # RSA 3072, e = 65537
EC_SPKI_BYTES = 91  # P-256, uncompressed point
CHALLENGE_BYTES = 32
SIGNATURE_BYTES = 64  # Web Crypto ECDSA P-256: raw r || s, 32 bytes each


def _lowercase(value: str) -> str:
    return value.lower()


Username = Annotated[
    str,
    StringConstraints(strict=True, max_length=USERNAME_MAX_LEN, pattern=USERNAME_INPUT_PATTERN),
    AfterValidator(_lowercase),
]


class RegisterRequest(BaseModel):
    """Only public keys. A private key in any field is rejected by extra="forbid"
    and by the exact-length checks."""

    model_config = ConfigDict(extra="forbid", strict=True)

    username: Username
    encPublicKey: _b64_bytes(RSA_SPKI_BYTES, RSA_SPKI_BYTES)
    signPublicKey: _b64_bytes(EC_SPKI_BYTES, EC_SPKI_BYTES)
    # Signature over the registration message with the new private signing key
    # (proves the user holds the private key for signPublicKey).
    proof: _b64_bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: Username


class ChallengeResponse(BaseModel):
    challenge: str
    expiresIn: int


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: Username
    challenge: _b64_bytes(CHALLENGE_BYTES, CHALLENGE_BYTES)
    signature: _b64_bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)


class UserResponse(BaseModel):
    username: str


class MyMessagesResponse(BaseModel):
    messages: list[MessageResponse]
