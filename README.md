Members: Ricardo Ruiz

# Secure Message Board

## Requirements

- [Node.js](https://nodejs.org/) 20 or newer
- [pnpm](https://pnpm.io/installation): install it with `npm install -g pnpm` or `corepack enable`
- [Python](https://www.python.org/) 3.11 or newer
- [Docker Desktop](https://www.docker.com/products/docker-desktop/), to run PostgreSQL

## How to run

**1. Configure secrets.** Copy `.env.example` to `.env` and replace every `change-me` with a long random
password. Use the same app password in `APP_DB_PASSWORD` and `DATABASE_URL`. `.env` is ignored by git.

**2. Start PostgreSQL.** With Docker Desktop running:

```bash
docker compose up -d
```

The first time the container starts, [server/db/init/01-init.sh](server/db/init/01-init.sh) creates the `messages` table and the
limited `msgboard_app` role, [server/db/init/02-users.sh](server/db/init/02-users.sh) creates the `users`, `login_challenges`, and
`sessions` tables, and [server/db/init/03-direct-messages.sh](server/db/init/03-direct-messages.sh) creates the `direct_messages` table. These scripts only run when the data volume is empty. To start over with a
fresh database: `docker compose down -v`.

If your database was created before user accounts were added, add the new tables once with:

```bash
docker compose exec db sh /docker-entrypoint-initdb.d/02-users.sh
```

If it was created before message passing was added, add the `direct_messages` table once with:

```bash
docker compose exec db sh /docker-entrypoint-initdb.d/03-direct-messages.sh
```

In Git Bash, put `MSYS_NO_PATHCONV=1 ` in front of that command, or Git Bash turns the container path into a Windows path.

**3. Start the API server** (in a second terminal):

```bash
cd server
python -m venv .venv
.venv\Scripts\activate          # Windows; on macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**4. Start the front end** (in a third terminal):

```bash
pnpm install
pnpm dev
```

Then open the URL Vite prints (usually http://localhost:5173). Vite forwards `/api` requests to the
FastAPI server on port 8000.

- **Encrypt page** (`/encrypt`): enter a passphrase (at least 15 characters) and plaintext, then click **Encrypt**. Optionally type an
  index, then click **Save** to store the encrypted message on the server. Leave the index blank to get a random one.
- **Decrypt page** (`/decrypt`): paste the JSON and enter the same passphrase, then click **Decrypt**.
- **Look up page** (`/lookup`): enter an index to download its encrypted message, then enter the passphrase
  to decrypt it in the browser.
- **Register page** (`/register`): pick a username and a key file passphrase (at least 15 characters). The
  browser makes your key pairs, sends only the public keys, and downloads your encrypted key file.
- **Log in page** (`/login`): choose your key file and enter its passphrase. The browser signs a one-time
  challenge from the server, then shows **My messages** (`/messages`).
- **Send page** (`/send`, logged in): type the recipient's username and click **Find user**. The page shows
  their key fingerprint. Type a message and click **Encrypt and send**. The browser encrypts it with a new
  AES-256-GCM key, wraps that key with the recipient's RSA-OAEP public key, and signs it with your ECDSA key.
- **My messages** (`/messages`, logged in): lists the messages sent to you (sender and time). Click **Open**
  to check the sender's signature and decrypt the message in your browser, using the private keys loaded from
  your key file at login. The page also shows your own key fingerprint, after checking that the keys the
  server publishes for you match your key file.

See [user-keys-writeup.md](user-keys-writeup.md) for how users, keys, and login work, and
[messaging-writeup.md](messaging-writeup.md) for how messages between users are encrypted and signed.

To serve the production build with its Content-Security-Policy header: `pnpm build`, then `pnpm preview`.

> Web Crypto only works in a secure context, so use `localhost` or HTTPS. Opening `index.html` directly from the file system will not work.

## API

The server only stores and returns cipher text. It never receives the passphrase or plaintext.

| Method | Path | Body / result |
| --- | --- | --- |
| `POST` | `/api/messages` | `{"index": "optional-or-null", "message": {v, kdf, iter, salt, iv, ct}}` → `201 {"index": "..."}`. `409` if the index is taken, `422` if malformed, `413` if over 100 KB |
| `GET` | `/api/messages/{index}` | → `200 {"index": "...", "message": {v, kdf, iter, salt, iv, ct}}`, or `404` |

What the server accepts:

- **Index:** 1–64 characters, only `A-Z a-z 0-9 _ -`. If none is given, the server generates 16 random bytes (22 characters).
- **salt:** standard Base64 of exactly 16 bytes. **iv:** exactly 12 bytes. **ct:** 16 bytes to 64 KiB.
- **v** must be `1`, **kdf** must be `"PBKDF2-SHA256"`, **iter** must be between 100,000 and 2,000,000.
- No other fields. The whole request body must be 100 KB or less.

### Users and login

The server only stores public keys. It never receives a private key or the key file passphrase.

| Method | Path | Body / result |
| --- | --- | --- |
| `POST` | `/api/users` | `{username, encPublicKey, signPublicKey, proof}` → `201 {"username": "..."}`. `409` if the username is taken, `422` if malformed or the keys/proof are wrong |
| `POST` | `/api/login/challenge` | `{username}` → `200 {"challenge": "...", "expiresIn": 60}`. `404` for an unknown user, `429` if 5 challenges are already open |
| `POST` | `/api/login/verify` | `{username, challenge, signature}` → `200 {"username": "..."}` and sets the `session` cookie, or `401` |
| `POST` | `/api/logout` | → `204`, ends the session |
| `GET` | `/api/me` | → `200 {"username": "..."}`, or `401` |
| `GET` | `/api/me/messages` | → `200 {"messages": [{id, sender, sentAt}]}`, newest first (up to 200), or `401` |

- **username:** 3–32 characters, `A-Z a-z 0-9 _ -`, starting with a letter. Lowercased by the server.
- **encPublicKey:** Base64 SPKI of an RSA-OAEP 3072-bit key with e = 65537 (422 bytes).
- **signPublicKey:** Base64 SPKI of an ECDSA P-256 key (91 bytes).
- **proof / signature:** Base64 of the raw 64-byte ECDSA P-256 / SHA-256 signature from Web Crypto.
- **challenge:** Base64 of the 32 bytes the server sent.

### Direct messages

Encrypted and signed in the browser. The server can't read them. All of these require a login.

| Method | Path | Body / result |
| --- | --- | --- |
| `GET` | `/api/users/{username}/keys` | → `200 {username, encPublicKey, signPublicKey}`, `404` for an unknown user |
| `POST` | `/api/direct-messages` | `{v, id, recipient, wrappedKey, iv, ct, signature}` → `201 {"id": "..."}`. `404` unknown recipient, `409` id already used, `422` malformed or the signature isn't by your signing key |
| `GET` | `/api/me/messages/{id}` | → `200 {v, id, sender, recipient, wrappedKey, iv, ct, signature, sentAt}`, or `404` (also for a message sent to someone else) |

- **There is no sender field.** The server sets the sender from the login session, and rejects a request that includes one.
- **v** must be `1`. **id:** 32 lowercase hex characters, random, chosen by the sender's browser.
- **wrappedKey:** Base64 of exactly 384 bytes (the AES-256 key wrapped with RSA-OAEP-3072/SHA-256).
- **iv:** exactly 12 bytes. **ct:** 16 bytes to 64 KiB (the AES-GCM cipher text with its tag).
- **signature:** raw 64-byte ECDSA P-256 / SHA-256 signature over
  the lines `msgboard-dm-v1`, `id`, `sender`, `recipient`, `wrappedKey`, `iv`, `ct`, joined with `\n`. The
  server checks it with the sender's stored key, and the recipient's browser checks it again before decrypting.

## Testing

```bash
pnpm test         # front-end tests (crypto, keys, API client)

cd server
.venv\Scripts\python -m pytest     # API tests, using an in-memory store (no database needed)
```

The tests in [src/crypto.test.js](src/crypto.test.js) check:

- the message format
- that decrypting returns the original plaintext, including Unicode
- that every message gets a new salt and IV
- that a wrong passphrase or a tampered message is rejected
- that malformed input is rejected, including an iteration count or salt length the server wouldn't accept
- that a passphrase under 15 characters is refused when encrypting

The tests in [src/api.test.js](src/api.test.js) check that a save request carries only the encrypted fields, never the
passphrase or plaintext, and that registration sends only public keys, never a private key.

The tests in [src/keys.test.js](src/keys.test.js) check the key types and sizes, that the key file round-trips and
loads as non-extractable keys, that a wrong passphrase or a changed username in the key file is rejected,
and that login and registration signatures can't be swapped. They also check that the logged-in session
can only be made from non-extractable private keys of the right kind, and is frozen once made.

The tests in [server/tests/test_domain.py](server/tests/test_domain.py) check the domain primitives in
[server/app/domain.py](server/app/domain.py) (`Username`, `MessageIndex`, the two public key types, `SessionToken`),
that a `StoredMessage` can't be created in an invalid state, and that the stores refuse plain strings and bytes.

The tests in [server/tests/test_users.py](server/tests/test_users.py) check registration (username rules, case-insensitive
uniqueness, key types, the proof signature), login (single-use and expiring challenges, wrong keys,
signatures over the wrong bytes, DER signatures), the session cookie flags, and the idle and absolute
session timeouts.

The tests in [src/messaging.test.js](src/messaging.test.js) check direct messages: that they round-trip, that
every message gets a new AES key, IV, and id, that only the recipient's private key can unwrap them, that a
changed field, a forged or re-signed message, a wrong sender, or an AES-128 key is rejected, that weak or
swapped public keys from the server are refused, and that the signed bytes match the server's.

The tests in [server/tests/test_direct_messages.py](server/tests/test_direct_messages.py) check that the sender always comes from the
login, that the server refuses signatures by anyone but the logged-in user or naming a different recipient,
that users can only list and open their own messages, that ids can't be reused, and the size and format checks.

The tests in [server/tests/test_api.py](server/tests/test_api.py) check the server's validation: index rules, Base64 and
length checks, size limits, no overwriting an existing index, and that errors don't echo input back. To also
run the round-trip test against the real database, set `TEST_DATABASE_URL` to the same value as
`DATABASE_URL` before running pytest (this also tests the user, challenge, and session queries, including
that the 5-open-challenges limit holds when 10 requests arrive at once).
