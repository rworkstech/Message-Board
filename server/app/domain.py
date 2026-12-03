"""Domain primitives and entities (Secure by Design, ch. 5 and 6).

Each class wraps one value (or one entity) and checks its rules when it is created, so an
object of the type is always valid. Code that takes a Username can't be handed an unchecked
string, and code that takes an EncryptionPublicKey can't be handed the signing key by mistake.

Every limit the server enforces is defined once, here. This module has no web or database
code in it: models.py adapts these types for Pydantic, and store.py takes them as arguments.
"""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

# ---- Encrypted message limits (keep in sync with server/db/init/01-init.sh and src/crypto.js) ----
MESSAGE_VERSION = 1
KDF_NAME = "PBKDF2-SHA256"
SALT_BYTES = 16
IV_BYTES = 12
GCM_TAG_BYTES = 16
CT_MIN_BYTES = GCM_TAG_BYTES  # an empty plaintext still produces the 16-byte tag
CT_MAX_BYTES = 64 * 1024  # 64 KiB of decoded cipher text
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000  # same cap the browser enforces on decrypt

# ---- Key, signature, and login sizes ----
RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537
RSA_SPKI_BYTES = 422  # exact DER size of a Web Crypto RSA-3072, e = 65537 SPKI
EC_SPKI_BYTES = 91  # exact DER size of a Web Crypto P-256 SPKI (uncompressed point)
SIGNATURE_BYTES = 64  # Web Crypto ECDSA P-256: raw r || s, 32 bytes each
CHALLENGE_BYTES = 32


def require_type(value, expected: type, what: str) -> None:
    """Raises TypeError unless value is an instance of expected."""
    if not isinstance(value, expected):
        raise TypeError(f"{what} must be {expected.__name__}, not {type(value).__name__}")


def b64encode(raw: bytes) -> str:
    """Standard Base64, as text. Used for the API's JSON and for the bytes users sign."""
    return base64.b64encode(raw).decode("ascii")


# fullmatch() is used for every pattern in this module, because in Python "$" also matches
# just before a trailing "\n".

# ---------------------------------------------------------------------------
# Username
# ---------------------------------------------------------------------------

USERNAME_MAX_LEN = 32
_USERNAME_TYPED = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,31}")  # as typed: ASCII, either case
_USERNAME_STORED = re.compile(r"[a-z][a-z0-9_-]{2,31}")  # as stored: lowercase


@dataclass(frozen=True, slots=True)
class Username:
    """A lowercase username: 3-32 characters, letters, digits, - and _, starting with a letter.

    Username("alice") only accepts the stored (already lowercase) form. Use
    Username.from_input() for a name a person typed.
    """

    value: str

    def __post_init__(self):
        require_type(self.value, str, "username")
        if not _USERNAME_STORED.fullmatch(self.value):
            raise ValueError("username must be 3-32 lowercase letters, digits, - or _")

    @classmethod
    def from_input(cls, typed: str) -> "Username":
        """Checks the name as typed, then lowercases it. The check comes first because some
        non-ASCII characters lowercase to ASCII ones (the Kelvin sign becomes "k")."""
        require_type(typed, str, "username")
        if not _USERNAME_TYPED.fullmatch(typed):
            raise ValueError(
                "username must be 3-32 characters: letters, digits, - or _, starting with a letter"
            )
        return cls(typed.lower())

    def __str__(self) -> str:
        return self.value


# ---------------------------------------------------------------------------
# Message index
# ---------------------------------------------------------------------------

INDEX_MAX_LEN = 64
_INDEX = re.compile(r"[A-Za-z0-9_-]{1,64}")
GENERATED_INDEX_BYTES = 16  # 128 bits -> 22 URL-safe characters, infeasible to guess


@dataclass(frozen=True, slots=True)
class MessageIndex:
    """1-64 characters: letters, digits, - and _. Safe in a URL path and in SQL parameters."""

    value: str

    def __post_init__(self):
        require_type(self.value, str, "index")
        if not _INDEX.fullmatch(self.value):
            raise ValueError("index must be 1-64 characters: letters, digits, - or _")

    @classmethod
    def generate(cls) -> "MessageIndex":
        return cls(secrets.token_urlsafe(GENERATED_INDEX_BYTES))

    def __str__(self) -> str:
        return self.value


# ---------------------------------------------------------------------------
# Public keys
# ---------------------------------------------------------------------------


def _load_spki(der: bytes):
    try:
        return load_der_public_key(der)
    except (ValueError, TypeError):
        raise ValueError("not a valid SPKI public key") from None


@dataclass(frozen=True, slots=True)
class EncryptionPublicKey:
    """An RSA-OAEP public key: exactly RSA-3072 with e = 65537, as 422-byte SPKI DER."""

    der: bytes

    def __post_init__(self):
        require_type(self.der, bytes, "encryption key")
        if len(self.der) != RSA_SPKI_BYTES:
            raise ValueError(f"encryption key must be {RSA_SPKI_BYTES} bytes of SPKI")
        key = _load_spki(self.der)
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("encryption key must be an RSA public key")
        if key.key_size != RSA_KEY_BITS:
            raise ValueError(f"encryption key must be {RSA_KEY_BITS} bits")
        if key.public_numbers().e != RSA_PUBLIC_EXPONENT:
            raise ValueError(f"encryption key must use exponent {RSA_PUBLIC_EXPONENT}")


@dataclass(frozen=True, slots=True)
class SigningPublicKey:
    """An ECDSA P-256 public key as 91-byte SPKI DER."""

    der: bytes

    def __post_init__(self):
        require_type(self.der, bytes, "signing key")
        if len(self.der) != EC_SPKI_BYTES:
            raise ValueError(f"signing key must be {EC_SPKI_BYTES} bytes of SPKI")
        key = _load_spki(self.der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("signing key must be an ECDSA P-256 public key")

    def verify(self, signature: bytes, data: bytes) -> bool:
        """Verifies a Web Crypto ECDSA P-256 / SHA-256 signature.

        Web Crypto produces the raw 64-byte form (r || s). The cryptography library expects
        DER, so the two halves are re-encoded first. Any other length is rejected.
        """
        if not isinstance(signature, bytes) or len(signature) != SIGNATURE_BYTES:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        try:
            _load_spki(self.der).verify(
                encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256())
            )
        except InvalidSignature:
            return False
        return True


# ---------------------------------------------------------------------------
# Session token
# ---------------------------------------------------------------------------

SESSION_TOKEN_BYTES = 32
_SESSION_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")  # token_urlsafe(32) is always 43 characters


@dataclass(frozen=True, slots=True, repr=False)
class SessionToken:
    """The secret in the session cookie: 256 random bits, URL-safe Base64.

    Only hash() is ever stored. repr() and str() hide the value, so a token can't end up in
    a log or an error message by accident.
    """

    value: str

    def __post_init__(self):
        require_type(self.value, str, "session token")
        if not _SESSION_TOKEN.fullmatch(self.value):
            raise ValueError("not a session token")

    @classmethod
    def generate(cls) -> "SessionToken":
        return cls(secrets.token_urlsafe(SESSION_TOKEN_BYTES))

    @classmethod
    def from_cookie(cls, raw: str | None) -> "SessionToken | None":
        """None for a missing or malformed cookie, so it is never even looked up."""
        try:
            return cls(raw)
        except (TypeError, ValueError):
            return None

    def hash(self) -> bytes:
        # The token is 256 random bits, so a plain hash is enough (no salt or slow KDF needed).
        return hashlib.sha256(self.value.encode("ascii")).digest()

    def __repr__(self) -> str:
        return "SessionToken(<hidden>)"

    __str__ = __repr__


# ---------------------------------------------------------------------------
# Encrypted message (entity)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredMessage:
    """One encrypted message, as raw bytes. Frozen, keyword-only (so salt and iv can't be
    swapped by position), and checked when created, with the same rules as the API and the
    database. store.py builds one from every row it reads, so a bad row fails here."""

    version: int
    kdf: str
    iterations: int
    salt: bytes
    iv: bytes
    ciphertext: bytes

    def __post_init__(self):
        if type(self.version) is not int or self.version != MESSAGE_VERSION:
            raise ValueError(f"version must be {MESSAGE_VERSION}")
        if self.kdf != KDF_NAME:
            raise ValueError(f"kdf must be {KDF_NAME}")
        if type(self.iterations) is not int or not (
            MIN_ITERATIONS <= self.iterations <= MAX_ITERATIONS
        ):
            raise ValueError(f"iterations must be {MIN_ITERATIONS} to {MAX_ITERATIONS}")
        for name, value, low, high in (
            ("salt", self.salt, SALT_BYTES, SALT_BYTES),
            ("iv", self.iv, IV_BYTES, IV_BYTES),
            ("ciphertext", self.ciphertext, CT_MIN_BYTES, CT_MAX_BYTES),
        ):
            require_type(value, bytes, name)
            if not (low <= len(value) <= high):
                raise ValueError(f"{name} has the wrong length")


# ---------------------------------------------------------------------------
# Direct messages: user to user, end-to-end encrypted (see the message passing write-up)
# ---------------------------------------------------------------------------
#
# The browser encrypts each message with a new AES-256-GCM key, wraps that key with the
# recipient's RSA-OAEP public key, and signs everything with the sender's ECDSA key. The
# server stores these fields as they are. It can't unwrap the key or read the message.

DM_VERSION = 1
MESSAGE_ID_HEX_LEN = 32  # 16 random bytes, made by the sender's browser and signed
WRAPPED_KEY_BYTES = RSA_KEY_BITS // 8  # RSA-OAEP output is always the modulus size: 384 bytes
INBOX_LIMIT = 200  # newest messages returned by one inbox request

_MESSAGE_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True, slots=True)
class MessageId:
    """A direct message's id: 32 lowercase hex characters (128 random bits).

    The sender's browser picks it and it is covered by the signature, so the server can't
    show one signed message twice under different ids. The database refuses a repeat."""

    value: str

    def __post_init__(self):
        require_type(self.value, str, "message id")
        if not _MESSAGE_ID.fullmatch(self.value):
            raise ValueError("message id must be 32 lowercase hex characters")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class PublicKeys:
    """A user's two public keys, as handed to other users."""

    username: Username
    enc: EncryptionPublicKey
    sign: SigningPublicKey

    def __post_init__(self):
        require_type(self.username, Username, "username")
        require_type(self.enc, EncryptionPublicKey, "enc")
        require_type(self.sign, SigningPublicKey, "sign")


@dataclass(frozen=True, slots=True, kw_only=True)
class DirectMessage:
    """One encrypted, signed message from sender to recipient. Checked when created, with the
    same rules as the API and the database, and built from every row the store reads.

    The sender is always the logged-in user (main.py). No request field can set it."""

    id: MessageId
    version: int
    sender: Username
    recipient: Username
    wrapped_key: bytes
    iv: bytes
    ciphertext: bytes
    signature: bytes

    def __post_init__(self):
        require_type(self.id, MessageId, "id")
        if type(self.version) is not int or self.version != DM_VERSION:
            raise ValueError(f"version must be {DM_VERSION}")
        require_type(self.sender, Username, "sender")
        require_type(self.recipient, Username, "recipient")
        for name, value, low, high in (
            ("wrapped_key", self.wrapped_key, WRAPPED_KEY_BYTES, WRAPPED_KEY_BYTES),
            ("iv", self.iv, IV_BYTES, IV_BYTES),
            ("ciphertext", self.ciphertext, CT_MIN_BYTES, CT_MAX_BYTES),
            ("signature", self.signature, SIGNATURE_BYTES, SIGNATURE_BYTES),
        ):
            require_type(value, bytes, name)
            if not (low <= len(value) <= high):
                raise ValueError(f"{name} has the wrong length")


@dataclass(frozen=True, slots=True, kw_only=True)
class InboxEntry:
    """What the message list shows: who sent it and when. Nothing about its contents."""

    id: MessageId
    sender: Username
    sent_at: datetime

    def __post_init__(self):
        require_type(self.id, MessageId, "id")
        require_type(self.sender, Username, "sender")
        require_type(self.sent_at, datetime, "sent_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReceivedMessage:
    """A direct message as read back from the database, with the server's timestamp."""

    message: DirectMessage
    sent_at: datetime

    def __post_init__(self):
        require_type(self.message, DirectMessage, "message")
        require_type(self.sent_at, datetime, "sent_at")
