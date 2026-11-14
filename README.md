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
limited `msgboard_app` role. That script only runs when the data volume is empty. To start over with a
fresh database: `docker compose down -v`.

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

- **Encrypt page** (`/encrypt`): enter a passphrase and plaintext, then click **Encrypt**. Optionally type an
  index, then click **Save** to store the encrypted message on the server. Leave the index blank to get a random one.
- **Decrypt page** (`/decrypt`): paste the JSON and enter the same passphrase, then click **Decrypt**.
- **Look up page** (`/lookup`): enter an index to download its encrypted message, then enter the passphrase
  to decrypt it in the browser.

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

## Testing

```bash
pnpm test         # front-end tests (crypto + API client)

cd server
.venv\Scripts\python -m pytest     # API tests, using an in-memory store (no database needed)
```

The tests in [src/crypto.test.js](src/crypto.test.js) check:

- the message format
- that decrypting returns the original plaintext, including Unicode
- that every message gets a new salt and IV
- that a wrong passphrase or a tampered message is rejected
- that malformed input is rejected

The tests in [src/api.test.js](src/api.test.js) check that a save request carries only the encrypted fields, never the
passphrase or plaintext.

The tests in [server/tests/test_api.py](server/tests/test_api.py) check the server's validation: index rules, Base64 and
length checks, size limits, no overwriting an existing index, and that errors don't echo input back. To also
run the round-trip test against the real database, set `TEST_DATABASE_URL` to the same value as
`DATABASE_URL` before running pytest.
