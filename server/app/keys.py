"""The exact bytes the browser signs. See user-keys-writeup.md.

The key checks and signature verification live on the key types in domain.py
(EncryptionPublicKey, SigningPublicKey).
"""

from .domain import EncryptionPublicKey, SigningPublicKey, Username, b64encode, require_type

# Labels that say what a signature is for. A login signature can never be accepted as a
# registration proof (or, later, a message signature), because the signed bytes differ.
# The browser builds exactly the same strings (src/keys.js).
LOGIN_LABEL = "msgboard-login-v1"
REGISTER_LABEL = "msgboard-register-v1"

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
