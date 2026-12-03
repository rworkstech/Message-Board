"""The exact bytes the browser signs. See user-keys-writeup.md.

The key checks and signature verification live on the key types in domain.py
(EncryptionPublicKey, SigningPublicKey).
"""

from .domain import (
    DirectMessage,
    EncryptionPublicKey,
    SigningPublicKey,
    Username,
    b64encode,
    require_type,
)

# Labels that say what a signature is for. A login signature can never be accepted as a
# registration proof or a message signature, because the signed bytes differ.
# The browser builds exactly the same strings (src/keys.js, src/messaging.js).
LOGIN_LABEL = "msgboard-login-v1"
REGISTER_LABEL = "msgboard-register-v1"
MESSAGE_LABEL = "msgboard-dm-v1"

# Both messages put the username on its own line. A Username can't contain "\n", and that is
# what makes the bytes unambiguous, so a plain str is refused: an unchecked value can never
# get in.


def login_message(username: Username, challenge: bytes) -> bytes:
    require_type(username, Username, "username")
    return f"{LOGIN_LABEL}\n{username.value}\n{b64encode(challenge)}".encode()


def registration_message(
    username: Username, enc_key: EncryptionPublicKey, sign_key: SigningPublicKey
) -> bytes:
    require_type(username, Username, "username")
    return (
        f"{REGISTER_LABEL}\n{username.value}\n"
        f"{b64encode(enc_key.der)}\n{b64encode(sign_key.der)}".encode()
    )


def direct_message_bytes(msg: DirectMessage) -> bytes:
    """The bytes the sender signs: every stored field except the signature itself.

    The sender and recipient are included, so the server can't change who a message is from
    or give it to someone else without breaking the signature. The id is included, so the
    recipient can spot the same message shown twice. Each value is on its own line and none
    can contain a newline (usernames, hex, and Base64 can't), so the bytes are unambiguous.
    """
    require_type(msg, DirectMessage, "message")
    return "\n".join(
        [
            MESSAGE_LABEL,
            msg.id.value,
            msg.sender.value,
            msg.recipient.value,
            b64encode(msg.wrapped_key),
            b64encode(msg.iv),
            b64encode(msg.ciphertext),
        ]
    ).encode()
