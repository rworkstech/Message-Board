# API reference

All endpoints are served by the FastAPI app in [server/app/main.py](../server/app/main.py) under `/api`. In development, Vite forwards `/api` to `http://127.0.0.1:8000`.

## Passphrase messages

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

## Users and login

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

## Direct messages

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

