"""Shared test helpers: keys made with the cryptography library, signed the way Web Crypto
signs, one valid encrypted message, a test user, and in-memory stand-ins for the stores.

The fake stores behave like the real ones in store.py, including only accepting domain types,
so the API tests run without PostgreSQL."""

import base64
import secrets
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from app.domain import (
    DirectMessage,
    EncryptionPublicKey,
    InboxEntry,
    MessageId,
    PublicKeys,
    ReceivedMessage,
    SessionToken,
    SigningPublicKey,
    Username,
)
from app.keys import direct_message_bytes, login_message, registration_message


def spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def raw_sign(private_key, data: bytes) -> bytes:
    """Sign like Web Crypto: ECDSA P-256 / SHA-256, returned as raw r || s."""
    r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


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


def new_message_id() -> str:
    return secrets.token_hex(16)


class User:
    def __init__(self, username: str):
        self.username = username
        self.sign_key = ec.generate_private_key(ec.SECP256R1())
        self.enc_spki = RSA_SPKI
        self.sign_spki = spki(self.sign_key.public_key())

    def register_body(self, username=None, **overrides):
        name = (username or self.username).lower()
        body = {
            "username": username or self.username,
            "encPublicKey": b64(self.enc_spki),
            "signPublicKey": b64(self.sign_spki),
            "proof": b64(
                raw_sign(
                    self.sign_key,
                    registration_message(
                        Username(name),
                        EncryptionPublicKey(self.enc_spki),
                        SigningPublicKey(self.sign_spki),
                    ),
                )
            ),
        }
        body.update(overrides)
        return body

    def sign_challenge(self, challenge_b64: str, username=None) -> str:
        challenge = base64.b64decode(challenge_b64)
        data = login_message(Username(username or self.username), challenge)
        return b64(raw_sign(self.sign_key, data))

    def send_body(
        self, recipient: str, signed_as=None, signed_to=None, ciphertext=b"\x06" * 48, **overrides
    ):
        """A direct message from this user, signed the way the browser signs it.

        signed_as / signed_to put a different sender or recipient into the signed bytes
        than the server will use, to test that the server notices. Fields in overrides are
        changed after signing.
        """
        msg_id = overrides.pop("id", new_message_id())
        fields = dict(wrapped_key=b"\x04" * 384, iv=b"\x05" * 12, ciphertext=ciphertext)
        signed = DirectMessage(
            id=MessageId(msg_id),
            version=1,
            sender=Username(signed_as or self.username),
            recipient=Username(signed_to or recipient.lower()),
            signature=b"\x00" * 64,  # not part of the signed bytes
            **fields,
        )
        body = {
            "v": 1,
            "id": msg_id,
            "recipient": recipient,
            "wrappedKey": b64(fields["wrapped_key"]),
            "iv": b64(fields["iv"]),
            "ct": b64(fields["ciphertext"]),
            "signature": b64(raw_sign(self.sign_key, direct_message_bytes(signed))),
        }
        body.update(overrides)
        return body


class FakeUserStore:
    """Behaves like UserStore, with a clock the tests can move forward. Like the real store,
    it only accepts domain types."""

    def __init__(self):
        self.now = 1_000_000.0
        self.users = {}  # username -> (enc_spki, sign_spki)
        self.challenges = {}  # challenge -> (username, expires_at)
        self.sessions = {}  # token_hash -> [username, idle_expires_at, expires_at]

    def create_user(self, username, enc, sign):
        assert isinstance(username, Username)
        assert isinstance(enc, EncryptionPublicKey) and isinstance(sign, SigningPublicKey)
        if username.value in self.users:
            return False
        self.users[username.value] = (enc.der, sign.der)
        return True

    def user_exists(self, username):
        assert isinstance(username, Username)
        return username.value in self.users

    def get_sign_public_key(self, username):
        assert isinstance(username, Username)
        row = self.users.get(username.value)
        return None if row is None else SigningPublicKey(row[1])

    def get_public_keys(self, username):
        assert isinstance(username, Username)
        row = self.users.get(username.value)
        if row is None:
            return None
        return PublicKeys(
            username=username, enc=EncryptionPublicKey(row[0]), sign=SigningPublicKey(row[1])
        )

    def create_challenge(self, username, challenge, ttl, max_open):
        assert isinstance(username, Username)
        self.challenges = {c: v for c, v in self.challenges.items() if v[1] > self.now}
        if sum(1 for u, _ in self.challenges.values() if u == username.value) >= max_open:
            return False
        self.challenges[challenge] = (username.value, self.now + ttl)
        return True

    def consume_challenge(self, username, challenge):
        assert isinstance(username, Username)
        row = self.challenges.get(challenge)
        if row is None or row[0] != username.value:
            return False
        del self.challenges[challenge]
        return row[1] > self.now

    def create_session(self, token, username, idle, max_s):
        assert isinstance(token, SessionToken) and isinstance(username, Username)
        self.sessions[token.hash()] = [username.value, self.now + idle, self.now + max_s]

    def touch_session(self, token, idle):
        assert isinstance(token, SessionToken)
        row = self.sessions.get(token.hash())
        if row is None or row[1] <= self.now or row[2] <= self.now:
            return None
        row[1] = min(self.now + idle, row[2])
        return Username(row[0])

    def delete_session(self, token):
        assert isinstance(token, SessionToken)
        self.sessions.pop(token.hash(), None)


class FakeDirectMessageStore:
    """Behaves like DirectMessageStore: reads only ever return the recipient's own messages."""

    def __init__(self, clock: FakeUserStore):
        self.clock = clock  # shares the user store's clock, which the tests move forward
        self.rows = {}  # id -> (DirectMessage, sent_at)

    def insert(self, msg):
        assert isinstance(msg, DirectMessage)
        if msg.id.value in self.rows:
            return False
        self.rows[msg.id.value] = (msg, datetime.fromtimestamp(self.clock.now, timezone.utc))
        return True

    def inbox(self, recipient, limit):
        assert isinstance(recipient, Username) and isinstance(limit, int)
        mine = [(m, t) for m, t in self.rows.values() if m.recipient == recipient]
        mine.sort(key=lambda row: (-row[1].timestamp(), row[0].id.value))
        return [InboxEntry(id=m.id, sender=m.sender, sent_at=t) for m, t in mine[:limit]]

    def get_for_recipient(self, recipient, msg_id):
        assert isinstance(recipient, Username) and isinstance(msg_id, MessageId)
        row = self.rows.get(msg_id.value)
        if row is None or row[0].recipient != recipient:
            return None
        return ReceivedMessage(message=row[0], sent_at=row[1])
