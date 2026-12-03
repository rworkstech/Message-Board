"""Direct message tests: the domain types, the signed bytes, and the API.

The server can't decrypt anything, so the cipher text here is filler. What matters is who the
server says sent a message, who can read it, and which signatures it accepts."""

import base64
import hashlib
import os

import pytest
from fastapi.testclient import TestClient
from helpers import (
    RSA_SPKI,
    FakeDirectMessageStore,
    FakeUserStore,
    User,
    b64,
    new_message_id,
)

from app.domain import (
    DirectMessage,
    EncryptionPublicKey,
    InboxEntry,
    MessageId,
    SigningPublicKey,
    Username,
)
from app.keys import direct_message_bytes
from app.main import app, get_direct_message_store, get_user_store
from app.store import DirectMessageStore


def message(**changes) -> DirectMessage:
    fields = dict(
        id=MessageId("00112233445566778899aabbccddeeff"),
        version=1,
        sender=Username("alice"),
        recipient=Username("bob"),
        wrapped_key=bytes(range(256)) + bytes(range(128)),
        iv=bytes(range(12)),
        ciphertext=bytes(range(16)),
        signature=b"\x00" * 64,
    )
    fields.update(changes)
    return DirectMessage(**fields)


# ---- Domain types ----------------------------------------------------------------------


def test_message_id_accepts_32_lowercase_hex():
    assert MessageId("0" * 32).value == "0" * 32
    assert len(new_message_id()) == 32
    MessageId(new_message_id())


@pytest.mark.parametrize(
    "bad", ["", "0" * 31, "0" * 33, "A" * 32, "g" * 32, "0" * 31 + "\n", "../" + "0" * 29, None, 5]
)
def test_message_id_rejects(bad):
    with pytest.raises((TypeError, ValueError)):
        MessageId(bad)


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": True},
        {"id": "00112233445566778899aabbccddeeff"},  # plain str, not a MessageId
        {"sender": "alice"},
        {"recipient": "bob"},
        {"wrapped_key": b"\x00" * 383},
        {"wrapped_key": b"\x00" * 385},
        {"iv": b"\x00" * 16},
        {"ciphertext": b"\x00" * 15},
        {"ciphertext": b"\x00" * (64 * 1024 + 1)},
        {"signature": b"\x00" * 63},
        {"signature": "not bytes"},
    ],
)
def test_direct_message_cannot_be_created_invalid(change):
    with pytest.raises((TypeError, ValueError)):
        message(**change)


def test_direct_message_is_frozen():
    msg = message()
    with pytest.raises(Exception):
        msg.sender = Username("mallory")


def test_store_refuses_unchecked_values():
    store = DirectMessageStore(pool=None)
    with pytest.raises(TypeError):
        store.inbox("bob", 10)
    with pytest.raises(TypeError):
        store.get_for_recipient(Username("bob"), "00112233445566778899aabbccddeeff")
    with pytest.raises(TypeError):
        store.insert({"sender": "alice"})


# ---- Signed bytes ----------------------------------------------------------------------


def test_signed_bytes_layout():
    data = direct_message_bytes(message())
    lines = data.decode().split("\n")
    assert lines[:4] == ["msgboard-dm-v1", "00112233445566778899aabbccddeeff", "alice", "bob"]
    assert len(lines) == 7


def test_signed_bytes_match_the_browser():
    # The same vector is in src/messaging.test.js. If the two ever differ, no message
    # signed by a browser would be accepted by the server.
    digest = hashlib.sha256(direct_message_bytes(message())).hexdigest()
    assert digest == "f3d59ea1ca3823a868bb40bc223a2d549a81d75730cb8f1f42ad26d581cdffae"


def test_signed_bytes_cover_every_field_except_the_signature():
    base = direct_message_bytes(message())
    assert direct_message_bytes(message(signature=b"\x01" * 64)) == base
    for change in (
        {"id": MessageId("f" * 32)},
        {"sender": Username("mallory")},
        {"recipient": Username("carol")},
        {"wrapped_key": b"\x01" * 384},
        {"iv": b"\x01" * 12},
        {"ciphertext": b"\x01" * 16},
    ):
        assert direct_message_bytes(message(**change)) != base, change


def test_signed_bytes_refuse_a_plain_dict():
    with pytest.raises(TypeError):
        direct_message_bytes({"sender": "alice"})


# ---- API -------------------------------------------------------------------------------


@pytest.fixture
def users():
    return FakeUserStore()


@pytest.fixture
def dms(users):
    return FakeDirectMessageStore(users)


@pytest.fixture
def make_client(users, dms):
    """Each client has its own cookie jar, so each one can be logged in as a different user."""
    app.dependency_overrides[get_user_store] = lambda: users
    app.dependency_overrides[get_direct_message_store] = lambda: dms
    yield lambda: TestClient(app, base_url="https://testserver")
    app.dependency_overrides.clear()


def logged_in(make_client, user: User) -> TestClient:
    client = make_client()
    r = client.post("/api/users", json=user.register_body())
    assert r.status_code in (201, 409), r.text
    r = client.post("/api/login/challenge", json={"username": user.username})
    challenge = r.json()["challenge"]
    r = client.post(
        "/api/login/verify",
        json={
            "username": user.username,
            "challenge": challenge,
            "signature": user.sign_challenge(challenge),
        },
    )
    assert r.status_code == 200, r.text
    return client


@pytest.fixture
def alice():
    return User("alice")


@pytest.fixture
def bob():
    return User("bob")


@pytest.fixture
def mallory():
    return User("mallory")


@pytest.fixture
def as_alice(make_client, alice):
    return logged_in(make_client, alice)


@pytest.fixture
def as_bob(make_client, bob):
    return logged_in(make_client, bob)


@pytest.fixture
def as_mallory(make_client, mallory):
    return logged_in(make_client, mallory)


# -- Looking up public keys --


def test_key_lookup_requires_login(make_client, as_bob):
    r = make_client().get("/api/users/bob/keys")
    assert r.status_code == 401


def test_key_lookup_returns_both_public_keys(as_alice, as_bob, bob):
    r = as_alice.get("/api/users/Bob/keys")  # typed names are case-insensitive
    assert r.status_code == 200
    assert r.json() == {
        "username": "bob",
        "encPublicKey": b64(RSA_SPKI),
        "signPublicKey": b64(bob.sign_spki),
    }


def test_key_lookup_unknown_user(as_alice):
    assert as_alice.get("/api/users/nobody/keys").status_code == 404


@pytest.mark.parametrize("bad", ["ab", "a" * 33, "al%20ice", "al.ice", "%E2%84%AAate"])
def test_key_lookup_rejects_bad_usernames(as_alice, bad):
    assert as_alice.get(f"/api/users/{bad}/keys").status_code == 422


def test_there_is_no_list_of_all_users(as_alice):
    assert as_alice.get("/api/users").status_code in (404, 405)


# -- Sending --


def test_send_requires_login(make_client, as_bob, alice):
    r = make_client().post("/api/direct-messages", json=alice.send_body("bob"))
    assert r.status_code == 401


def test_send_and_receive(as_alice, as_bob, alice, dms, users):
    body = alice.send_body("bob")
    r = as_alice.post("/api/direct-messages", json=body)
    assert r.status_code == 201, r.text
    assert r.json() == {"id": body["id"]}

    stored, _ = dms.rows[body["id"]]
    assert stored.sender == Username("alice")
    assert stored.recipient == Username("bob")

    inbox = as_bob.get("/api/me/messages").json()["messages"]
    assert len(inbox) == 1
    # The list shows the sender and the time, nothing about the contents.
    assert set(inbox[0]) == {"id", "sender", "sentAt"}
    assert inbox[0]["id"] == body["id"] and inbox[0]["sender"] == "alice"

    full = as_bob.get(f"/api/me/messages/{body['id']}").json()
    assert full["sender"] == "alice" and full["recipient"] == "bob"
    for field in ("id", "wrappedKey", "iv", "ct", "signature"):
        assert full[field] == body[field], field
    assert full["v"] == 1 and "sentAt" in full


def test_recipient_name_is_case_insensitive(as_alice, as_bob, alice):
    r = as_alice.post("/api/direct-messages", json=alice.send_body("BOB"))
    assert r.status_code == 201, r.text
    assert len(as_bob.get("/api/me/messages").json()["messages"]) == 1


def test_sender_cannot_be_set_by_the_request(as_mallory, as_bob, mallory, dms):
    body = mallory.send_body("bob")
    body["sender"] = "alice"
    r = as_mallory.post("/api/direct-messages", json=body)
    assert r.status_code == 422
    assert dms.rows == {}


def test_cannot_sign_as_someone_else(as_mallory, as_alice, as_bob, mallory, alice, dms):
    # Mallory's own key, but she claims to be alice in the signed bytes.
    r = as_mallory.post("/api/direct-messages", json=mallory.send_body("bob", signed_as="alice"))
    assert r.status_code == 422
    # A message alice really signed, replayed from mallory's session.
    r = as_mallory.post("/api/direct-messages", json=alice.send_body("bob"))
    assert r.status_code == 422
    assert dms.rows == {}


def test_signature_must_name_the_real_recipient(as_alice, as_bob, make_client, alice, dms):
    logged_in(make_client, User("carol"))
    r = as_alice.post("/api/direct-messages", json=alice.send_body("carol", signed_to="bob"))
    assert r.status_code == 422
    assert dms.rows == {}


@pytest.mark.parametrize("field", ["wrappedKey", "iv", "ct"])
def test_changed_field_breaks_the_signature(as_alice, as_bob, alice, field):
    body = alice.send_body("bob")
    raw = bytearray(base64.b64decode(body[field]))
    raw[0] ^= 1
    body[field] = b64(bytes(raw))
    assert as_alice.post("/api/direct-messages", json=body).status_code == 422


def test_unknown_recipient(as_alice, alice, dms):
    r = as_alice.post("/api/direct-messages", json=alice.send_body("nobody"))
    assert r.status_code == 404
    assert dms.rows == {}


def test_duplicate_id_is_not_overwritten(as_alice, as_bob, alice, dms):
    msg_id = new_message_id()
    first = alice.send_body("bob", id=msg_id)
    assert as_alice.post("/api/direct-messages", json=first).status_code == 201
    # Validly signed, same id, different content.
    second = alice.send_body("bob", id=msg_id, ciphertext=b"\x07" * 48)
    assert as_alice.post("/api/direct-messages", json=second).status_code == 409
    assert as_alice.post("/api/direct-messages", json=first).status_code == 409
    assert b64(dms.rows[msg_id][0].ciphertext) == first["ct"]


def test_can_send_to_yourself(as_alice, alice):
    assert as_alice.post("/api/direct-messages", json=alice.send_body("alice")).status_code == 201
    assert len(as_alice.get("/api/me/messages").json()["messages"]) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"v": 2},
        {"v": "1"},
        {"id": "A" * 32},
        {"id": "0" * 31},
        {"wrappedKey": b64(b"\x00" * 256)},
        {"iv": b64(b"\x00" * 16)},
        {"ct": b64(b"\x00" * 8)},
        {"signature": b64(b"\x00" * 70)},
        {"wrappedKey": "not base64!"},
        {"recipient": "bo b"},
        {"plaintext": "hello"},
    ],
)
def test_malformed_messages_are_rejected(as_alice, as_bob, alice, dms, change):
    body = alice.send_body("bob")
    body.update(change)
    assert as_alice.post("/api/direct-messages", json=body).status_code == 422
    assert dms.rows == {}


def test_oversized_cipher_text_is_rejected(as_alice, as_bob, alice):
    body = alice.send_body("bob", ct=b64(b"\x00" * (64 * 1024 + 1)))
    assert as_alice.post("/api/direct-messages", json=body).status_code in (413, 422)


# -- Reading --


def test_inbox_requires_login(make_client):
    assert make_client().get("/api/me/messages").status_code == 401
    assert make_client().get(f"/api/me/messages/{new_message_id()}").status_code == 401


def test_users_only_see_their_own_messages(as_alice, as_bob, as_mallory, alice, mallory):
    to_bob = alice.send_body("bob")
    to_mallory = alice.send_body("mallory")
    assert as_alice.post("/api/direct-messages", json=to_bob).status_code == 201
    assert as_alice.post("/api/direct-messages", json=to_mallory).status_code == 201

    assert [m["id"] for m in as_bob.get("/api/me/messages").json()["messages"]] == [to_bob["id"]]
    assert [m["id"] for m in as_mallory.get("/api/me/messages").json()["messages"]] == [
        to_mallory["id"]
    ]
    # The sender's own inbox doesn't include what they sent.
    assert as_alice.get("/api/me/messages").json()["messages"] == []


def test_cannot_open_someone_elses_message(as_alice, as_bob, as_mallory, alice):
    body = alice.send_body("bob")
    as_alice.post("/api/direct-messages", json=body)
    # Same 404 as a message that doesn't exist, for the recipient's peers and the sender alike.
    for client in (as_mallory, as_alice):
        r = client.get(f"/api/me/messages/{body['id']}")
        assert r.status_code == 404
        assert r.json() == {"detail": "No such message."}
    assert as_bob.get(f"/api/me/messages/{new_message_id()}").json() == {"detail": "No such message."}


@pytest.mark.parametrize("bad", ["ABC", "0" * 31, "0" * 33, "..%2F..%2Fetc"])
def test_bad_message_id_in_path(as_bob, bad):
    assert as_bob.get(f"/api/me/messages/{bad}").status_code in (404, 422)


def test_inbox_is_newest_first(as_alice, as_bob, alice, users):
    ids = []
    for _ in range(3):
        body = alice.send_body("bob")
        ids.append(body["id"])
        as_alice.post("/api/direct-messages", json=body)
        users.now += 10
    listed = [m["id"] for m in as_bob.get("/api/me/messages").json()["messages"]]
    assert listed == list(reversed(ids))


# ---- Real database (optional) -----------------------------------------------------------


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
def test_real_database_direct_message_store():
    import secrets

    from psycopg_pool import ConnectionPool

    from app.store import UserStore

    with ConnectionPool(os.environ["TEST_DATABASE_URL"], open=True) as pool:
        user_store = UserStore(pool)
        store = DirectMessageStore(pool)
        sender, recipient, other = (User("t" + secrets.token_hex(8)) for _ in range(3))
        for u in (sender, recipient, other):
            assert user_store.create_user(
                Username(u.username),
                EncryptionPublicKey(u.enc_spki),
                SigningPublicKey(u.sign_spki),
            )
        keys = user_store.get_public_keys(Username(recipient.username))
        assert keys.sign == SigningPublicKey(recipient.sign_spki)

        msg = message(
            id=MessageId(new_message_id()),
            sender=Username(sender.username),
            recipient=Username(recipient.username),
        )
        assert store.insert(msg) is True
        assert store.insert(msg) is False  # no overwrite

        got = store.get_for_recipient(Username(recipient.username), msg.id)
        assert got.message == msg
        assert store.get_for_recipient(Username(other.username), msg.id) is None
        assert store.get_for_recipient(Username(sender.username), msg.id) is None

        inbox = store.inbox(Username(recipient.username), 10)
        assert inbox == [InboxEntry(id=msg.id, sender=msg.sender, sent_at=got.sent_at)]
        assert store.inbox(Username(other.username), 10) == []
