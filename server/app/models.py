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
