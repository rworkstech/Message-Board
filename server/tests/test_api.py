"""API tests. The real database is replaced by an in-memory store, so these run without
PostgreSQL; they check the validation, status codes, and index handling."""

import base64
import os

import pytest
from fastapi.testclient import TestClient

from helpers import GOOD_MESSAGE

from app.domain import MessageIndex, StoredMessage
from app.main import app, get_store


def b64(n: int, fill: int = 1) -> str:
    return base64.b64encode(bytes([fill]) * n).decode()


def valid_message(**overrides):
    msg = {
        "v": 1,
        "kdf": "PBKDF2-SHA256",
        "iter": 600_000,
        "salt": b64(16),
        "iv": b64(12),
        "ct": b64(40),
    }
    msg.update(overrides)
    return msg


class FakeStore:
    """Behaves like MessageStore, including only accepting domain types."""

    def __init__(self):
        self.rows: dict[str, StoredMessage] = {}

    def insert(self, index, msg):
        assert isinstance(index, MessageIndex) and isinstance(msg, StoredMessage)
        if index.value in self.rows:
            return False
        self.rows[index.value] = msg
        return True

    def get(self, index):
        assert isinstance(index, MessageIndex)
        return self.rows.get(index.value)


@pytest.fixture
def store():
    return FakeStore()


@pytest.fixture
def client(store):
    app.dependency_overrides[get_store] = lambda: store
    # No "with" block, so the lifespan (real DB pool) is not started.
    yield TestClient(app)
    app.dependency_overrides.clear()


# ---- happy paths --------------------------------------------------------------


def test_round_trip_with_user_index(client):
    msg = valid_message()
    r = client.post("/api/messages", json={"index": "my-note_1", "message": msg})
    assert r.status_code == 201
    assert r.json() == {"index": "my-note_1"}

    r = client.get("/api/messages/my-note_1")
    assert r.status_code == 200
    assert r.json() == {"index": "my-note_1", "message": msg}


def test_generated_index_is_random_and_url_safe(client, store):
    r1 = client.post("/api/messages", json={"message": valid_message()})
    r2 = client.post("/api/messages", json={"index": None, "message": valid_message()})
    assert r1.status_code == r2.status_code == 201
    i1, i2 = r1.json()["index"], r2.json()["index"]
    assert i1 != i2
    assert len(i1) == 22  # 16 random bytes, URL-safe Base64 without padding
    assert set(store.rows) == {i1, i2}


def test_server_stores_binary_not_base64(client, store):
    client.post("/api/messages", json={"index": "bin", "message": valid_message()})
    row = store.rows["bin"]
    assert len(row.salt) == 16 and len(row.iv) == 12 and len(row.ciphertext) == 40


def test_empty_plaintext_ciphertext_is_accepted(client):
    # An empty plaintext still produces the 16-byte GCM tag.
    r = client.post("/api/messages", json={"message": valid_message(ct=b64(16))})
    assert r.status_code == 201


def test_max_size_ciphertext_is_accepted(client):
    r = client.post("/api/messages", json={"message": valid_message(ct=b64(64 * 1024))})
    assert r.status_code == 201


def test_responses_are_not_cached(client):
    r = client.get("/api/messages/nothing-here")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"


# ---- index rules ---------------------------------------------------------------


def test_duplicate_index_is_rejected_and_not_overwritten(client, store):
    first = valid_message(ct=b64(20, fill=1))
    second = valid_message(ct=b64(20, fill=2))
    assert client.post("/api/messages", json={"index": "dup", "message": first}).status_code == 201
    r = client.post("/api/messages", json={"index": "dup", "message": second})
    assert r.status_code == 409
    assert client.get("/api/messages/dup").json()["message"] == first


@pytest.mark.parametrize(
    "bad_index",
    [
        "",
        "a" * 65,
        "has space",
        "slash/",
        "dot.",
        "quote'; DROP TABLE messages;--",
        "üñí",
        "%00",
        123,
    ],
)
def test_bad_index_rejected_on_create(client, store, bad_index):
    r = client.post("/api/messages", json={"index": bad_index, "message": valid_message()})
    assert r.status_code == 422
    assert store.rows == {}


@pytest.mark.parametrize("bad_index", ["a" * 65, "has space", "x'--", "%27", "a.b"])
def test_bad_index_rejected_on_lookup(client, bad_index):
    r = client.get(f"/api/messages/{bad_index}")
    assert r.status_code in (404, 422)
    assert "message" not in r.json()


def test_unknown_index_is_404(client):
    r = client.get("/api/messages/does-not-exist")
    assert r.status_code == 404


def test_64_char_index_is_accepted(client):
    idx = "a" * 64
    assert client.post("/api/messages", json={"index": idx, "message": valid_message()}).status_code == 201
    assert client.get(f"/api/messages/{idx}").status_code == 200


# ---- message validation ----------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"v": 2},
        {"v": "1"},
        {"kdf": "PBKDF2-SHA1"},
        {"iter": 99_999},
        {"iter": 2_000_001},
        {"iter": "600000"},
        {"iter": 600000.0},
        {"salt": b64(15)},
        {"salt": b64(17)},
        {"iv": b64(16)},
        {"ct": b64(15)},
        {"ct": b64(64 * 1024 + 1)},
        {"ct": "not base64!"},
        {"ct": "QUJD"[:3]},  # bad padding / length
        {"ct": "-_-_" * 6},  # URL-safe alphabet is not accepted
        {"ct": b64(20) + "\n"},
        {"salt": None},
        {"extra": "field"},
    ],
)
def test_bad_message_rejected(client, store, overrides):
    r = client.post("/api/messages", json={"message": valid_message(**overrides)})
    assert r.status_code == 422, overrides
    assert store.rows == {}


@pytest.mark.parametrize("field", ["v", "kdf", "iter", "salt", "iv", "ct"])
def test_missing_field_rejected(client, field):
    msg = valid_message()
    del msg[field]
    assert client.post("/api/messages", json={"message": msg}).status_code == 422


def test_passphrase_or_plaintext_fields_are_rejected(client, store):
    # Extra fields are refused, so a buggy client can't accidentally store secrets.
    for extra in ({"passphrase": "hunter2"}, {"plaintext": "hi"}):
        r = client.post("/api/messages", json={"message": valid_message(), **extra})
        assert r.status_code == 422
    assert store.rows == {}


def test_validation_errors_do_not_echo_input(client):
    secret_looking = "x" * 70  # too long, so it fails validation
    r = client.post("/api/messages", json={"index": secret_looking, "message": valid_message()})
    assert r.status_code == 422
    assert secret_looking not in r.text


# ---- request size ----------------------------------------------------------------


def test_oversized_body_rejected_by_content_length(client, store):
    body = b'{"message": {"ct": "' + b"A" * 200_000 + b'"}}'
    r = client.post("/api/messages", content=body, headers={"content-type": "application/json"})
    assert r.status_code == 413
    assert store.rows == {}


def test_oversized_chunked_body_rejected(client, store):
    def chunks():
        yield b'{"message": {"ct": "'
        for _ in range(30):
            yield b"A" * 10_000
        yield b'"}}'

    r = client.post("/api/messages", content=chunks(), headers={"content-type": "application/json"})
    assert r.status_code == 413
    assert store.rows == {}


def test_malformed_json_rejected(client):
    r = client.post(
        "/api/messages", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert r.status_code == 422


# ---- optional: real PostgreSQL --------------------------------------------------------


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
def test_real_database_round_trip():
    import secrets

    from psycopg_pool import ConnectionPool

    from app.store import MessageStore

    with ConnectionPool(os.environ["TEST_DATABASE_URL"], open=True) as pool:
        store = MessageStore(pool)
        idx = MessageIndex("test-" + secrets.token_hex(8))
        row = StoredMessage(**GOOD_MESSAGE)
        assert store.insert(idx, row) is True
        assert store.insert(idx, row) is False  # no overwrite
        assert store.get(idx) == row
        # An injection-shaped string can't even become a MessageIndex (see test_domain.py).
