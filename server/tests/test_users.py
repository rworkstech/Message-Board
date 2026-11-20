"""User registration and login tests. The database is replaced by an in-memory store with a
clock the tests control. Keys are made with the cryptography library, and signatures are
converted to the raw 64-byte form that Web Crypto produces."""

import base64
import hashlib
import os

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from app.keys import login_message, registration_message
from app.main import (
    CHALLENGE_TTL_SECONDS,
    MAX_OPEN_CHALLENGES,
    SESSION_IDLE_SECONDS,
    SESSION_MAX_SECONDS,
    app,
    get_user_store,
)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def spki(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def raw_sign(private_key, data: bytes) -> bytes:
    """Sign like Web Crypto: ECDSA P-256 / SHA-256, returned as raw r || s."""
    r, s = decode_dss_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# RSA-3072 generation is slow, so make one key for the whole module.
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=3072)


class User:
    def __init__(self, username: str):
        self.username = username
        self.sign_key = ec.generate_private_key(ec.SECP256R1())
        self.enc_spki = spki(RSA_KEY.public_key())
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
                    registration_message(name, b64(self.enc_spki), b64(self.sign_spki)),
                )
            ),
        }
        body.update(overrides)
        return body

    def sign_challenge(self, challenge_b64: str, username=None) -> str:
        return b64(raw_sign(self.sign_key, login_message(username or self.username, challenge_b64)))


class FakeUserStore:
    """Behaves like UserStore, with a clock the tests can move forward."""

    def __init__(self):
        self.now = 1_000_000.0
        self.users = {}
        self.challenges = {}  # challenge -> (username, expires_at)
        self.sessions = {}  # token_hash -> [username, idle_expires_at, expires_at]

    def create_user(self, username, enc, sign):
        if username in self.users:
            return False
        self.users[username] = (enc, sign)
        return True

    def get_sign_public_key(self, username):
        row = self.users.get(username)
        return None if row is None else row[1]

    def create_challenge(self, username, challenge, ttl, max_open):
        self.challenges = {c: v for c, v in self.challenges.items() if v[1] > self.now}
        if sum(1 for u, _ in self.challenges.values() if u == username) >= max_open:
            return False
        self.challenges[challenge] = (username, self.now + ttl)
        return True

    def consume_challenge(self, username, challenge):
        row = self.challenges.get(challenge)
        if row is None or row[0] != username:
            return False
        del self.challenges[challenge]
        return row[1] > self.now

    def create_session(self, token_hash, username, idle, max_s):
        self.sessions[token_hash] = [username, self.now + idle, self.now + max_s]

    def touch_session(self, token_hash, idle):
        row = self.sessions.get(token_hash)
        if row is None or row[1] <= self.now or row[2] <= self.now:
            return None
        row[1] = min(self.now + idle, row[2])
        return row[0]

    def delete_session(self, token_hash):
        self.sessions.pop(token_hash, None)


@pytest.fixture
def users():
    return FakeUserStore()


@pytest.fixture
def client(users):
    app.dependency_overrides[get_user_store] = lambda: users
    # https, so the client sends back the Secure session cookie.
    yield TestClient(app, base_url="https://testserver")
    app.dependency_overrides.clear()


@pytest.fixture
def alice():
    return User("alice")


def register(client, user, **kw):
    return client.post("/api/users", json=user.register_body(**kw))


def login(client, user, username=None):
    name = username or user.username
    r = client.post("/api/login/challenge", json={"username": name})
    assert r.status_code == 200, r.text
    challenge = r.json()["challenge"]
    return client.post(
        "/api/login/verify",
        json={
            "username": name,
            "challenge": challenge,
            "signature": user.sign_challenge(challenge, name.lower()),
        },
    )


# ---- registration --------------------------------------------------------------------


def test_register_stores_only_public_keys(client, users, alice):
    r = register(client, alice)
    assert r.status_code == 201
    assert r.json() == {"username": "alice"}
    assert users.users["alice"] == (alice.enc_spki, alice.sign_spki)


def test_spki_sizes_match_database_checks(alice):
    assert len(alice.enc_spki) == 422
    assert len(alice.sign_spki) == 91


def test_usernames_are_case_insensitive(client, users, alice):
    assert register(client, alice, username="Alice").status_code == 201
    assert list(users.users) == ["alice"]
    r = register(client, User("alice"), username="ALICE")
    assert r.status_code == 409


def test_duplicate_username_is_not_overwritten(client, users, alice):
    assert register(client, alice).status_code == 201
    other = User("alice")
    assert register(client, other).status_code == 409
    assert users.users["alice"][1] == alice.sign_spki


@pytest.mark.parametrize(
    "bad",
    [
        "ab",  # too short
        "a" * 33,  # too long
        "1abc",  # must start with a letter
        "al ice",
        "alice\n",
        "al.ice",
        "ålice",
        "Kate",  # Kelvin sign, lowercases to ASCII "k"
        "quote'; DROP TABLE users;--",
        123,
    ],
)
def test_bad_username_rejected(client, users, alice, bad):
    body = alice.register_body()
    body["username"] = bad
    assert client.post("/api/users", json=body).status_code == 422
    assert users.users == {}


def test_32_char_username_accepted(client):
    name = "a" * 32
    assert register(client, User(name)).status_code == 201


def test_wrong_key_types_rejected(client, users, alice):
    p384 = spki(ec.generate_private_key(ec.SECP384R1()).public_key())
    rsa2048 = spki(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
    cases = [
        {"signPublicKey": b64(p384)},  # wrong length for P-256 and wrong curve
        {"encPublicKey": b64(rsa2048)},  # too short
        {"encPublicKey": b64(b"\x30" + b"\x00" * 421)},  # right length, not a key
        {"signPublicKey": b64(b"\x30" + b"\x00" * 90)},
    ]
    for overrides in cases:
        assert register(client, alice, **overrides).status_code == 422, overrides
    assert users.users == {}


def test_swapped_keys_rejected(client, users, alice):
    body = alice.register_body()
    body["encPublicKey"], body["signPublicKey"] = body["signPublicKey"], body["encPublicKey"]
    assert client.post("/api/users", json=body).status_code == 422
    assert users.users == {}


def test_proof_from_another_key_rejected(client, users, alice):
    mallory = User("alice")
    # Alice's public keys, but signed by someone else's private key.
    body = alice.register_body(proof=mallory.register_body()["proof"])
    r = client.post("/api/users", json=body)
    assert r.status_code == 422
    assert users.users == {}


def test_proof_for_another_username_rejected(client, users, alice):
    body = alice.register_body()
    body["username"] = "bob"
    assert client.post("/api/users", json=body).status_code == 422
    assert users.users == {}


def test_private_key_fields_are_rejected(client, users, alice):
    for extra in ({"privateKey": "x"}, {"signPrivateKey": "x"}, {"passphrase": "x"}):
        body = {**alice.register_body(), **extra}
        assert client.post("/api/users", json=body).status_code == 422
    assert users.users == {}


# ---- login ----------------------------------------------------------------------------


def test_login_sets_secure_session_cookie(client, users, alice):
    register(client, alice)
    r = login(client, alice)
    assert r.status_code == 200
    assert r.json() == {"username": "alice"}

    cookie = r.headers["set-cookie"]
    assert cookie.startswith("session=")
    for attr in ("HttpOnly", "Secure", "SameSite=strict", "Path=/api", f"Max-Age={SESSION_MAX_SECONDS}"):
        assert attr.lower() in cookie.lower(), attr

    # Only the hash of the token is stored.
    token = client.cookies.get("session")
    assert list(users.sessions) == [hashlib.sha256(token.encode()).digest()]

    assert client.get("/api/me").json() == {"username": "alice"}
    assert client.get("/api/me/messages").json() == {"messages": []}


def test_login_username_is_case_insensitive(client, alice):
    register(client, alice)
    assert login(client, alice, username="ALICE").status_code == 200
    assert client.get("/api/me").json() == {"username": "alice"}


def test_challenge_is_32_random_bytes(client, alice):
    register(client, alice)
    a = client.post("/api/login/challenge", json={"username": "alice"}).json()
    b = client.post("/api/login/challenge", json={"username": "alice"}).json()
    assert len(base64.b64decode(a["challenge"])) == 32
    assert a["challenge"] != b["challenge"]
    assert a["expiresIn"] == CHALLENGE_TTL_SECONDS


def test_challenge_for_unknown_user_is_404(client):
    r = client.post("/api/login/challenge", json={"username": "nobody"})
    assert r.status_code == 404


def test_challenge_can_only_be_used_once(client, alice):
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    body = {"username": "alice", "challenge": challenge, "signature": alice.sign_challenge(challenge)}
    assert client.post("/api/login/verify", json=body).status_code == 200
    assert client.post("/api/login/verify", json=body).status_code == 401


def test_failed_attempt_also_uses_up_the_challenge(client, alice):
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    bad = {"username": "alice", "challenge": challenge, "signature": b64(b"\x01" * 64)}
    assert client.post("/api/login/verify", json=bad).status_code == 401
    good = {**bad, "signature": alice.sign_challenge(challenge)}
    assert client.post("/api/login/verify", json=good).status_code == 401


def test_expired_challenge_rejected(client, users, alice):
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    users.now += CHALLENGE_TTL_SECONDS + 1
    body = {"username": "alice", "challenge": challenge, "signature": alice.sign_challenge(challenge)}
    assert client.post("/api/login/verify", json=body).status_code == 401
    assert "set-cookie" not in client.post("/api/login/verify", json=body).headers


def test_made_up_challenge_rejected(client, alice):
    register(client, alice)
    challenge = b64(os.urandom(32))
    body = {"username": "alice", "challenge": challenge, "signature": alice.sign_challenge(challenge)}
    assert client.post("/api/login/verify", json=body).status_code == 401


def test_wrong_private_key_rejected(client, alice):
    register(client, alice)
    assert login(client, User("alice")).status_code == 401
    assert client.get("/api/me").status_code == 401


def test_challenge_issued_to_another_user_rejected(client, alice):
    bob = User("bob")
    register(client, alice)
    register(client, bob)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    body = {"username": "bob", "challenge": challenge, "signature": bob.sign_challenge(challenge)}
    assert client.post("/api/login/verify", json=body).status_code == 401


def test_signature_over_challenge_alone_rejected(client, alice):
    """The browser must sign the labelled message, not just the challenge bytes."""
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    sig = raw_sign(alice.sign_key, base64.b64decode(challenge))
    body = {"username": "alice", "challenge": challenge, "signature": b64(sig)}
    assert client.post("/api/login/verify", json=body).status_code == 401


def test_registration_proof_cannot_be_used_to_log_in(client, alice):
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    body = {"username": "alice", "challenge": challenge, "signature": alice.register_body()["proof"]}
    assert client.post("/api/login/verify", json=body).status_code == 401


def test_der_signature_rejected(client, alice):
    register(client, alice)
    challenge = client.post("/api/login/challenge", json={"username": "alice"}).json()["challenge"]
    der = alice.sign_key.sign(login_message("alice", challenge), ec.ECDSA(hashes.SHA256()))
    body = {"username": "alice", "challenge": challenge, "signature": b64(der)}
    assert client.post("/api/login/verify", json=body).status_code == 422


def test_too_many_open_challenges(client, users, alice):
    register(client, alice)
    for _ in range(MAX_OPEN_CHALLENGES):
        assert client.post("/api/login/challenge", json={"username": "alice"}).status_code == 200
    assert client.post("/api/login/challenge", json={"username": "alice"}).status_code == 429
    users.now += CHALLENGE_TTL_SECONDS + 1  # old ones expire
    assert client.post("/api/login/challenge", json={"username": "alice"}).status_code == 200


# ---- sessions ------------------------------------------------------------------------


def test_me_requires_login(client):
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me/messages").status_code == 401


def test_made_up_session_cookie_rejected(client):
    client.cookies.set("session", "x" * 43)
    assert client.get("/api/me").status_code == 401
    client.cookies.set("session", "x" * 5000)
    assert client.get("/api/me").status_code == 401


def test_logout_ends_the_session(client, users, alice):
    register(client, alice)
    login(client, alice)
    token = client.cookies.get("session")
    r = client.post("/api/logout")
    assert r.status_code == 204
    assert users.sessions == {}
    # Even if the browser kept the old cookie, it no longer works.
    client.cookies.set("session", token)
    assert client.get("/api/me").status_code == 401


def test_session_idle_timeout(client, users, alice):
    register(client, alice)
    login(client, alice)
    users.now += SESSION_IDLE_SECONDS - 10
    assert client.get("/api/me").status_code == 200  # activity pushes the timeout back
    users.now += SESSION_IDLE_SECONDS - 10
    assert client.get("/api/me").status_code == 200
    users.now += SESSION_IDLE_SECONDS + 1
    assert client.get("/api/me").status_code == 401


def test_session_absolute_timeout(client, users, alice):
    register(client, alice)
    login(client, alice)
    step = SESSION_IDLE_SECONDS - 10
    while users.now + step < 1_000_000 + SESSION_MAX_SECONDS:
        users.now += step
        assert client.get("/api/me").status_code == 200
    users.now = 1_000_000 + SESSION_MAX_SECONDS + 1
    assert client.get("/api/me").status_code == 401


def test_api_responses_have_csp(client):
    r = client.get("/api/me")
    assert r.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"


# ---- optional: real PostgreSQL --------------------------------------------------------


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
def test_real_database_user_store():
    import secrets
    import time

    from psycopg_pool import ConnectionPool

    from app.store import UserStore

    with ConnectionPool(os.environ["TEST_DATABASE_URL"], open=True) as pool:
        store = UserStore(pool)
        user = User("t" + secrets.token_hex(8))
        assert store.create_user(user.username, user.enc_spki, user.sign_spki) is True
        assert store.create_user(user.username, user.enc_spki, user.sign_spki) is False
        assert store.get_sign_public_key(user.username) == user.sign_spki

        # Single use.
        challenge = secrets.token_bytes(32)
        assert store.create_challenge(user.username, challenge, 60, 5) is True
        assert store.consume_challenge("someone-else", challenge) is False
        assert store.consume_challenge(user.username, challenge) is True
        assert store.consume_challenge(user.username, challenge) is False

        # Expiry.
        short = secrets.token_bytes(32)
        assert store.create_challenge(user.username, short, 1, 5) is True
        time.sleep(1.2)
        assert store.consume_challenge(user.username, short) is False

        # Limit on open challenges.
        for _ in range(5):
            assert store.create_challenge(user.username, secrets.token_bytes(32), 60, 5)
        assert store.create_challenge(user.username, secrets.token_bytes(32), 60, 5) is False

        # Sessions.
        token_hash = secrets.token_bytes(32)
        store.create_session(token_hash, user.username, 1800, 28800)
        assert store.touch_session(token_hash, 1800) == user.username
        store.delete_session(token_hash)
        assert store.touch_session(token_hash, 1800) is None
