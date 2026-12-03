"""Request/response shapes and input validation.

The server never decrypts anything, but it still rejects input that is the wrong shape, the
wrong size, or uses characters it doesn't expect. Every text field is parsed straight into the
value the code needs (a domain primitive from domain.py, or the decoded bytes of a Base64
field), so route handlers never see an unchecked string.
"""

import base64
import binascii
import re
from datetime import datetime
from typing import Annotated, Callable, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    PlainValidator,
    WithJsonSchema,
)

from .domain import (
    CHALLENGE_BYTES,
    CT_MAX_BYTES,
    CT_MIN_BYTES,
    DM_VERSION,
    EC_SPKI_BYTES,
    INDEX_MAX_LEN,
    IV_BYTES,
    KDF_NAME,
    MAX_ITERATIONS,
    MESSAGE_ID_HEX_LEN,
    MESSAGE_VERSION,
    MIN_ITERATIONS,
    RSA_SPKI_BYTES,
    SALT_BYTES,
    SIGNATURE_BYTES,
    USERNAME_MAX_LEN,
    WRAPPED_KEY_BYTES,
    DirectMessage,
    EncryptionPublicKey,
    InboxEntry,
    MessageId,
    MessageIndex,
    PublicKeys,
    ReceivedMessage,
    SigningPublicKey,
    StoredMessage,
    Username,
    b64encode,
)

MAX_BODY_BYTES = 100_000  # whole HTTP request body


# ---------------------------------------------------------------------------
# Field types
# ---------------------------------------------------------------------------


def _field(cls: type, parse: Callable[[str], object], max_length: int, to_json=str):
    """A field holding a cls value that travels as a JSON string.

    From a request: the value must be a string of at most max_length characters (checked
    before parsing, so huge input is rejected cheaply), and parse() turns it into a cls.
    A ValueError from parse() becomes a normal 422 response.
    From our own code (building a response): a cls value is accepted as it is, because it
    was checked when it was created.
    In the response JSON and the API docs: a string, made with to_json().
    """

    def validate(value):
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise ValueError("must be a string")
        if len(value) > max_length:
            raise ValueError(f"must be at most {max_length} characters")
        return parse(value)

    return Annotated[
        cls,
        PlainValidator(validate),
        PlainSerializer(to_json, return_type=str),
        WithJsonSchema({"type": "string", "maxLength": max_length}),
    ]


# ---- Base64 ----

_B64_RE = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def _b64_max_len(n_bytes: int) -> int:
    return 4 * ((n_bytes + 2) // 3)


def _b64decode(text: str, min_bytes: int, max_bytes: int) -> bytes:
    """Strict standard Base64 (no URL-safe alphabet, no whitespace, correct padding) that
    decodes to between min_bytes and max_bytes."""
    if not _B64_RE.fullmatch(text) or len(text) % 4 != 0:
        raise ValueError("must be standard Base64")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("must be standard Base64") from None
    if not (min_bytes <= len(raw) <= max_bytes):
        if min_bytes == max_bytes:
            raise ValueError(f"must decode to exactly {min_bytes} bytes")
        raise ValueError(f"must decode to between {min_bytes} and {max_bytes} bytes")
    return raw


def Base64Bytes(min_bytes: int, max_bytes: int):
    """Raw bytes that travel as Base64 text, decoding to min_bytes..max_bytes."""
    return _field(
        bytes,
        lambda text: _b64decode(text, min_bytes, max_bytes),
        _b64_max_len(max_bytes),
        to_json=b64encode,
    )


def _public_key_field(cls, n_bytes: int):
    """A public key that travels as Base64 SPKI. The key type checks itself (domain.py)."""
    return _field(
        cls,
        lambda text: cls(_b64decode(text, n_bytes, n_bytes)),
        _b64_max_len(n_bytes),
        to_json=lambda key: b64encode(key.der),
    )


# ---- Domain primitives ----

# Typed usernames are checked as typed, then lowercased (see Username.from_input).
UsernameField = _field(Username, Username.from_input, USERNAME_MAX_LEN)
MessageIndexField = _field(MessageIndex, MessageIndex, INDEX_MAX_LEN)
MessageIdField = _field(MessageId, MessageId, MESSAGE_ID_HEX_LEN)
EncryptionPublicKeyField = _public_key_field(EncryptionPublicKey, RSA_SPKI_BYTES)
SigningPublicKeyField = _public_key_field(SigningPublicKey, EC_SPKI_BYTES)


# ---------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------


class EncryptedMessage(BaseModel):
    """Exactly the JSON produced by encryptMessage() in src/crypto.js. salt, iv, and ct are
    held as raw bytes and sent as Base64."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    v: Literal[MESSAGE_VERSION]
    kdf: Literal[KDF_NAME]
    iter: int = Field(ge=MIN_ITERATIONS, le=MAX_ITERATIONS)
    salt: Base64Bytes(SALT_BYTES, SALT_BYTES)
    iv: Base64Bytes(IV_BYTES, IV_BYTES)
    ct: Base64Bytes(CT_MIN_BYTES, CT_MAX_BYTES)

    # The only two ways between the wire format and the stored entity. StoredMessage checks
    # the same rules itself when it is created, including for every row the store reads.

    def to_stored(self) -> StoredMessage:
        return StoredMessage(
            version=self.v,
            kdf=self.kdf,
            iterations=self.iter,
            salt=self.salt,
            iv=self.iv,
            ciphertext=self.ct,
        )

    @classmethod
    def from_stored(cls, stored: StoredMessage) -> "EncryptedMessage":
        return cls(
            v=stored.version,
            kdf=stored.kdf,
            iter=stored.iterations,
            salt=stored.salt,
            iv=stored.iv,
            ct=stored.ciphertext,
        )


class CreateMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    # Optional: if missing or null, the server generates a random index.
    index: MessageIndexField | None = None
    message: EncryptedMessage


class MessageResponse(BaseModel):
    index: MessageIndexField
    message: EncryptedMessage


class CreatedResponse(BaseModel):
    index: MessageIndexField


# ---------------------------------------------------------------------------
# Users and login (see user-keys-writeup.md)
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    """Only public keys. A private key in any field is rejected by extra="forbid"
    and by the exact-length and key-type checks."""

    model_config = ConfigDict(extra="forbid", strict=True)

    username: UsernameField
    encPublicKey: EncryptionPublicKeyField
    signPublicKey: SigningPublicKeyField
    # Signature over the registration message with the new private signing key
    # (proves the user holds the private key for signPublicKey).
    proof: Base64Bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: UsernameField


class ChallengeResponse(BaseModel):
    challenge: str
    expiresIn: int


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: UsernameField
    challenge: Base64Bytes(CHALLENGE_BYTES, CHALLENGE_BYTES)
    signature: Base64Bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)


class UserResponse(BaseModel):
    username: UsernameField


class UserKeysResponse(BaseModel):
    """A user's two public keys, so another user's browser can encrypt to them and check
    their signatures."""

    username: UsernameField
    encPublicKey: EncryptionPublicKeyField
    signPublicKey: SigningPublicKeyField

    @classmethod
    def from_keys(cls, keys: PublicKeys) -> "UserKeysResponse":
        return cls(username=keys.username, encPublicKey=keys.enc, signPublicKey=keys.sign)


# ---------------------------------------------------------------------------
# Direct messages
# ---------------------------------------------------------------------------


class SendDirectMessageRequest(BaseModel):
    """Exactly what encryptDirectMessage() in src/messaging.js produces.

    There is no sender field: the sender is the logged-in user, and extra="forbid" rejects a
    request that tries to name one."""

    model_config = ConfigDict(extra="forbid", strict=True)

    v: Literal[DM_VERSION]
    id: MessageIdField
    recipient: UsernameField
    wrappedKey: Base64Bytes(WRAPPED_KEY_BYTES, WRAPPED_KEY_BYTES)
    iv: Base64Bytes(IV_BYTES, IV_BYTES)
    ct: Base64Bytes(CT_MIN_BYTES, CT_MAX_BYTES)
    signature: Base64Bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)

    def to_message(self, sender: Username) -> DirectMessage:
        """sender must come from the login session (main.py)."""
        return DirectMessage(
            id=self.id,
            version=self.v,
            sender=sender,
            recipient=self.recipient,
            wrapped_key=self.wrappedKey,
            iv=self.iv,
            ciphertext=self.ct,
            signature=self.signature,
        )


class SentResponse(BaseModel):
    id: MessageIdField


class InboxEntryResponse(BaseModel):
    id: MessageIdField
    sender: UsernameField
    sentAt: datetime

    @classmethod
    def from_entry(cls, entry: InboxEntry) -> "InboxEntryResponse":
        return cls(id=entry.id, sender=entry.sender, sentAt=entry.sent_at)


class MyMessagesResponse(BaseModel):
    messages: list[InboxEntryResponse]


class DirectMessageResponse(BaseModel):
    """One message, with everything the recipient's browser needs to check and decrypt it."""

    v: int
    id: MessageIdField
    sender: UsernameField
    recipient: UsernameField
    wrappedKey: Base64Bytes(WRAPPED_KEY_BYTES, WRAPPED_KEY_BYTES)
    iv: Base64Bytes(IV_BYTES, IV_BYTES)
    ct: Base64Bytes(CT_MIN_BYTES, CT_MAX_BYTES)
    signature: Base64Bytes(SIGNATURE_BYTES, SIGNATURE_BYTES)
    sentAt: datetime

    @classmethod
    def from_received(cls, received: ReceivedMessage) -> "DirectMessageResponse":
        msg = received.message
        return cls(
            v=msg.version,
            id=msg.id,
            sender=msg.sender,
            recipient=msg.recipient,
            wrappedKey=msg.wrapped_key,
            iv=msg.iv,
            ct=msg.ciphertext,
            signature=msg.signature,
            sentAt=received.sent_at,
        )
