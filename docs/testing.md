# Testing


```bash
pnpm test         # front-end tests (crypto, keys, API client)

cd server
.venv\Scripts\python -m pytest     # API tests, using an in-memory store (no database needed)
```

The tests in [src/crypto.test.js](../src/crypto.test.js) check:

- the message format
- that decrypting returns the original plaintext, including Unicode
- that every message gets a new salt and IV
- that a wrong passphrase or a tampered message is rejected
- that malformed input is rejected, including an iteration count or salt length the server wouldn't accept
- that a passphrase under 15 characters is refused when encrypting

The tests in [src/api.test.js](../src/api.test.js) check that a save request carries only the encrypted fields, never the
passphrase or plaintext, and that registration sends only public keys, never a private key.

The tests in [src/keys.test.js](../src/keys.test.js) check the key types and sizes, that the key file round-trips and
loads as non-extractable keys, that a wrong passphrase or a changed username in the key file is rejected,
and that login and registration signatures can't be swapped. They also check that the logged-in session
can only be made from non-extractable private keys of the right kind, and is frozen once made.

The tests in [server/tests/test_domain.py](../server/tests/test_domain.py) check the domain primitives in
[server/app/domain.py](../server/app/domain.py) (`Username`, `MessageIndex`, the two public key types, `SessionToken`),
that a `StoredMessage` can't be created in an invalid state, and that the stores refuse plain strings and bytes.

The tests in [server/tests/test_users.py](../server/tests/test_users.py) check registration (username rules, case-insensitive
uniqueness, key types, the proof signature), login (single-use and expiring challenges, wrong keys,
signatures over the wrong bytes, DER signatures), the session cookie flags, and the idle and absolute
session timeouts.

The tests in [src/messaging.test.js](../src/messaging.test.js) check direct messages: that they round-trip, that
every message gets a new AES key, IV, and id, that only the recipient's private key can unwrap them, that a
changed field, a forged or re-signed message, a wrong sender, or an AES-128 key is rejected, that weak or
swapped public keys from the server are refused, and that the signed bytes match the server's.

The tests in [server/tests/test_direct_messages.py](../server/tests/test_direct_messages.py) check that the sender always comes from the
login, that the server refuses signatures by anyone but the logged-in user or naming a different recipient,
that users can only list and open their own messages, that ids can't be reused, and the size and format checks.

The tests in [server/tests/test_api.py](../server/tests/test_api.py) check the server's validation: index rules, Base64 and
length checks, size limits, no overwriting an existing index, and that errors don't echo input back. To also
run the round-trip test against the real database, set `TEST_DATABASE_URL` to the same value as
`DATABASE_URL` before running pytest (this also tests the user, challenge, and session queries, including
that the 5-open-challenges limit holds when 10 requests arrive at once).
