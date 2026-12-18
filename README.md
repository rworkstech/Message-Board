# Secure Message Board

An end-to-end encrypted message board. Every bit of encryption, decryption, and signing happens in the
browser with the Web Crypto API. The server stores only cipher text and public keys, so it can't read
a single message, even if it is compromised.

![React](https://img.shields.io/badge/React-19-61dafb?logo=react&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Python%203.11-009688?logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169e1?logo=postgresql&logoColor=white)
![Web Crypto](https://img.shields.io/badge/Crypto-Web%20Crypto%20API-0f766e)
![Tests](https://img.shields.io/badge/tests-341%20passing-brightgreen)

**Author:** Ricardo Ruiz

## Features

- **Passphrase messages.** Encrypt any text with a passphrase (PBKDF2-SHA256, 600,000 iterations, then
  AES-256-GCM), save the cipher text to the board under an index, and share the index and passphrase
  with whoever should read it.
- **User accounts with no passwords on the server.** At sign-up the browser generates an RSA-OAEP-3072
  key pair and an ECDSA P-256 key pair. The private keys go into an encrypted key file that only the
  user keeps. Login works by signing a one-time server challenge.
- **Private, signed direct messages.** Messages use hybrid encryption: a fresh AES-256-GCM key for each
  message, wrapped with the recipient's RSA public key and signed with the sender's ECDSA key. Only
  the recipient can read a message, and they can prove who sent it.
- **Key fingerprints.** Users can compare SHA-256 fingerprints outside the app to detect a server that
  hands out the wrong public key.
- **Built-in guide.** The home page explains both workflows, and every page lists what happens in your
  browser and what reaches the server.

## Security highlights

| Threat | Defense |
| --- | --- |
| Server or database breach | The server only ever sees cipher text, wrapped keys, and public keys. Private keys and passphrases never leave the browser. |
| Stolen session token | Session tokens are `HttpOnly; Secure; SameSite=Strict` cookies, stored as SHA-256 hashes, with 30-minute idle and 8-hour absolute timeouts. |
| Replayed login | Challenges are 32 random bytes, valid for 60 seconds, and used up atomically (`DELETE ... RETURNING`) before the signature is checked. |
| Impersonation | The server takes the sender from the session, never from the request. Both the server and the recipient's browser check every signature. |
| Script injection (XSS) | Strict Content-Security-Policy, messages rendered as text only, and private keys held as non-extractable `CryptoKey`s in memory only. |
| SQL injection and bad data | Parameterized queries only, Pydantic validation, server-side domain types, and database `CHECK` constraints that repeat every rule. |
| Compromised API process | The API connects as a least-privilege PostgreSQL role that can only `SELECT` and `INSERT`. |

The reasoning behind every choice, plus known limitations, is in the [design docs](docs/README.md).

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Browser (React + Web Crypto)"]
        UI[Pages] --> C[crypto.js / keys.js / messaging.js]
        C --> K[(Private keys<br/>non-extractable, in memory)]
    end
    C -- "cipher text, public keys, signatures" --> API[FastAPI server]
    API -- "parameterized SQL<br/>least-privilege role" --> DB[(PostgreSQL)]
    KF[[Encrypted key file<br/>kept by the user]] -. "loaded at login" .-> C
```

| Layer | Technology |
| --- | --- |
| Front end | React 19, React Router, Vite |
| Cryptography | Web Crypto API (PBKDF2, AES-GCM, RSA-OAEP, ECDSA P-256, SHA-256) |
| API | Python 3.11, FastAPI, Pydantic, `cryptography` |
| Database | PostgreSQL 17 in Docker, psycopg |
| Tests | Vitest (130 tests), pytest (211 tests) |

## Quick start

**Requirements:** [Node.js](https://nodejs.org/) 20+, [pnpm](https://pnpm.io/installation),
[Python](https://www.python.org/) 3.11+, and [Docker Desktop](https://www.docker.com/products/docker-desktop/).

**1. Configure secrets.** Copy `.env.example` to `.env` and replace every `change-me` with a long random
password. Use the same app password in `APP_DB_PASSWORD` and `DATABASE_URL`. Git ignores `.env`.

**2. Start PostgreSQL.**

```bash
docker compose up -d
```

On first start, the scripts in [server/db/init/](server/db/init/) create the tables and the limited
`msgboard_app` role. To start over with an empty database, run `docker compose down -v`.

<details>
<summary>Upgrading a database created by an older version</summary>

The init scripts only run when the data volume is empty. To add the user tables or the
`direct_messages` table to an existing database:

```bash
docker compose exec db sh /docker-entrypoint-initdb.d/02-users.sh
docker compose exec db sh /docker-entrypoint-initdb.d/03-direct-messages.sh
```

In Git Bash, put `MSYS_NO_PATHCONV=1 ` in front of these commands, or Git Bash turns the container path
into a Windows path.
</details>

**3. Start the API server** (second terminal):

```bash
cd server
python -m venv .venv
.venv\Scripts\activate          # Windows; on macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**4. Start the front end** (third terminal):

```bash
pnpm install
pnpm dev
```

Open the URL Vite prints (usually http://localhost:5173). The home page walks through how to use the app.

To serve the production build with its Content-Security-Policy header, run `pnpm build`, then `pnpm preview`.

> Web Crypto only works in a secure context, so use `localhost` or HTTPS. Opening `index.html` straight
> from the file system won't work.

## Using the app

**Passphrase messages** (no account needed)

1. **Encrypt:** enter a passphrase of at least 15 characters and your message, then click **Encrypt**.
2. **Save:** optionally pick an index, or leave it blank for a random one, then click **Save**.
3. **Share** the index and the passphrase with the reader, ideally over different channels.
4. **Look up:** the reader enters the index, then the passphrase, to decrypt the message in their browser.
   **Decrypt** does the same for encrypted JSON pasted in directly.

**Direct messages** (account needed)

1. **Register:** choose a username and a key file passphrase. Your browser makes your keys and
   downloads your encrypted key file. Keep it safe, because nobody can recover it for you.
2. **Log in:** choose your key file and enter its passphrase.
3. **Send:** look up a recipient, check their key fingerprint, then write and send your message.
4. **Inbox:** click **Open** on a message to verify the sender's signature and decrypt it.

Private keys live only in the page's memory, so reloading the page logs you out.

## Testing

```bash
pnpm test                          # front end: crypto, keys, messaging, API client

cd server
.venv\Scripts\python -m pytest     # API: in-memory store, no database needed
```

Set `TEST_DATABASE_URL` to run the database tests against PostgreSQL as well. See
[docs/testing.md](docs/testing.md) for what each suite covers.

## Documentation

| Document | Contents |
| --- | --- |
| [Passphrase encryption](docs/passphrase-encryption.md) | KDF, cipher, and message format choices |
| [Message storage](docs/storage.md) | FastAPI and PostgreSQL design, validation, least privilege |
| [Users, keys, and login](docs/user-keys.md) | Key pairs, the encrypted key file, challenge-response login, sessions |
| [Direct messages](docs/messaging.md) | Hybrid encryption, signatures, fingerprints, limitations |
| [API reference](docs/api.md) | Every endpoint, with request and response formats |
| [Testing](docs/testing.md) | What the front-end and server tests check |

## Project structure

```
├── src/                  React front end
│   ├── crypto.js         passphrase encryption (PBKDF2 + AES-GCM)
│   ├── keys.js           key pairs, key file, login signatures
│   ├── messaging.js      direct message encryption and signatures
│   ├── api.js            API client
│   ├── session.jsx       in-memory session holding the private keys
│   ├── components/       shared layout and icons
│   └── pages/            one component per page
├── server/
│   ├── app/              FastAPI app, models, domain types, storage
│   ├── db/init/          PostgreSQL schema and roles
│   └── tests/            pytest suite
└── docs/                 design write-ups and reference
```
