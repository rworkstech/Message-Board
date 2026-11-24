"""Domain primitives and entity rules (see design-review.md). No database is needed: every
check here happens before a query would run."""

import dataclasses

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from helpers import GOOD_MESSAGE, RSA_SPKI, spki

from app.domain import (
    EncryptionPublicKey,
    MessageIndex,
    SessionToken,
    SigningPublicKey,
    StoredMessage,
    Username,
)
from app.keys import login_message, registration_message
from app.models import EncryptedMessage
from app.store import MessageStore, UserStore

EC_SPKI = spki(ec.generate_private_key(ec.SECP256R1()).public_key())


# ---- Username -----------------------------------------------------------------------


def test_username_from_input_lowercases():
    assert Username.from_input("Alice_1") == Username("alice_1")


@pytest.mark.parametrize("bad", ["Alice", "alice\n", "al ice", "ab", "a" * 33, "1abc", ""])
def test_username_constructor_only_takes_the_stored_form(bad):
    with pytest.raises(ValueError):
        Username(bad)


@pytest.mark.parametrize(
    "bad",
    [
        "alice\n",
        "Kate",  # Kelvin sign, which lowercases to ASCII "k"
        "ålice",
        "a" * 33,
        "al.ice",
    ],
)
def test_username_from_input_rejects(bad):
    with pytest.raises(ValueError):
        Username.from_input(bad)


def test_username_rejects_non_strings():
    with pytest.raises(TypeError):
        Username(123)


def test_domain_primitives_are_immutable():
    name = Username("alice")
    with pytest.raises(dataclasses.FrozenInstanceError):
        name.value = "bob"


# ---- MessageIndex --------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad", ["", "a" * 65, "quote'; DROP TABLE messages;--", "a.b", "a/b", "abc\n"]
)
def test_bad_message_index_rejected(bad):
    with pytest.raises(ValueError):
        MessageIndex(bad)


def test_generated_index_is_valid_and_random():
    a, b = MessageIndex.generate(), MessageIndex.generate()
    assert a != b and len(a.value) == 22


# ---- Public keys ---------------------------------------------------------------------


def test_keys_accept_the_right_type():
    EncryptionPublicKey(RSA_SPKI)
    SigningPublicKey(EC_SPKI)


def test_swapped_keys_rejected():
    with pytest.raises(ValueError):
        EncryptionPublicKey(EC_SPKI)
    with pytest.raises(ValueError):
        SigningPublicKey(RSA_SPKI)


def test_right_size_garbage_key_rejected():
    with pytest.raises(ValueError):
        SigningPublicKey(b"\x30" + b"\x00" * 90)


def test_signing_key_rejects_non_raw_signature():
    key = SigningPublicKey(EC_SPKI)
    assert key.verify(b"\x01" * 63, b"data") is False
    assert key.verify("not bytes", b"data") is False


# ---- SessionToken --------------------------------------------------------------------


def test_session_token_value_never_appears_in_repr_or_str():
    token = SessionToken.generate()
    assert token.value not in repr(token)
    assert token.value not in str(token)


@pytest.mark.parametrize("raw", [None, "", "x" * 42, "x" * 44, "x" * 5000, "a" * 42 + "!"])
def test_malformed_session_cookie_is_ignored(raw):
    assert SessionToken.from_cookie(raw) is None


def test_session_token_hash_is_32_bytes():
    assert len(SessionToken.generate().hash()) == 32


# ---- Signed messages only take a real Username ------------------------------------------


def test_signed_messages_refuse_plain_strings():
    with pytest.raises(TypeError):
        login_message("alice\nmsgboard-register-v1", b"\x00" * 32)
    with pytest.raises(TypeError):
        registration_message(
            "alice", EncryptionPublicKey(RSA_SPKI), SigningPublicKey(EC_SPKI)
        )


# ---- StoredMessage entity ------------------------------------------------------------


def test_stored_message_valid():
    StoredMessage(**GOOD_MESSAGE)


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": True},
        {"kdf": "PBKDF2-SHA1"},
        {"iterations": 1},
        {"iterations": 2_000_001},
        {"salt": b"\x01" * 12},  # an IV-sized salt
        {"iv": b"\x02" * 16},  # a salt-sized IV
        {"ciphertext": b""},
        {"ciphertext": b"\x00" * (64 * 1024 + 1)},
        {"salt": "AQEBAQEBAQEBAQEBAQEBAQ=="},  # Base64 text instead of bytes
    ],
)
def test_stored_message_cannot_be_created_invalid(change):
    with pytest.raises((ValueError, TypeError)):
        StoredMessage(**{**GOOD_MESSAGE, **change})


def test_stored_message_is_keyword_only_and_frozen():
    with pytest.raises(TypeError):
        StoredMessage(*GOOD_MESSAGE.values())
    msg = StoredMessage(**GOOD_MESSAGE)
    with pytest.raises(dataclasses.FrozenInstanceError):
        msg.iterations = 1


def test_encrypted_message_round_trips_through_stored():
    stored = StoredMessage(**GOOD_MESSAGE)
    assert EncryptedMessage.from_stored(stored).to_stored() == stored


# ---- Stores only accept domain types ---------------------------------------------------
# The type checks run before the pool is touched, so no database is needed.


def test_message_store_refuses_plain_strings():
    store = MessageStore(pool=None)
    with pytest.raises(TypeError):
        store.get("abc")
    with pytest.raises(TypeError):
        store.insert("abc", StoredMessage(**GOOD_MESSAGE))


def test_user_store_refuses_unchecked_values():
    store = UserStore(pool=None)
    name = Username("alice")
    with pytest.raises(TypeError):
        store.create_user("alice", EncryptionPublicKey(RSA_SPKI), SigningPublicKey(EC_SPKI))
    with pytest.raises(TypeError):
        store.create_user(name, RSA_SPKI, EC_SPKI)  # raw bytes, unchecked
    with pytest.raises(TypeError):
        # swapped: right types, wrong order
        store.create_user(name, SigningPublicKey(EC_SPKI), EncryptionPublicKey(RSA_SPKI))
    with pytest.raises(TypeError):
        store.touch_session("x" * 43, 1800)  # a raw token, which would be stored unhashed
