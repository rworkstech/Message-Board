# Users, keys, and login

## Why I chose my user and key design

- **Username rules, 3–32 characters, case-insensitive:** Letters, numbers, `-` and `_`, starting with a letter. "Alice" and "alice" are the same user, so nobody can register a name that looks the same as someone else's. Usernames are checked as typed and then lowercased, in the browser, the API, and a database `CHECK`. I check before lowercasing because a few non-ASCII characters lowercase to ASCII letters (the Kelvin sign `K` becomes `k`). Allowing only ASCII also rules out lookalike Unicode names. The username is the table's primary key, and inserts use `ON CONFLICT DO NOTHING`, so two people can't grab the same name at the same moment. A taken name returns 409.
- **RSA key size, 3072 bits with SHA-256 and e = 65537:** 3072-bit RSA gives about 128-bit security, the same level as P-256. Keys are made once, at sign-up, so the extra second or so over 2048 is fine. 4096 takes several seconds and adds nothing at this security level. RSA-OAEP-3072 can only encrypt 318 bytes, so later it will wrap a random AES key rather than encrypt messages directly.
- **Public key format, SPKI:** The browser exports each public key as SPKI and sends it as Base64. The server stores the raw bytes in `BYTEA`, the same way it stores salt, IV, and cipher text. Python's `cryptography` library loads SPKI directly. The server parses both keys and only accepts an RSA-3072 key with e = 65537 and an ECDSA P-256 key. The browser also signs the registration with the new private signing key, which proves it really holds the private key for the public key it's registering.
- **Key file, PKCS#8 encrypted with my passphrase scheme:** Both private keys are exported as PKCS#8 and encrypted with the same scheme as messages: PBKDF2-SHA256 with 600,000 iterations, then AES-256-GCM. The file type, version, and username sit in the clear so the login page can read them, and they're also passed to AES-GCM as additional data. Changing the username in the file makes decryption fail. The file is downloaded with `Blob` and `URL.createObjectURL`, so it never touches the server. The passphrase must be at least 15 characters (the NIST SP 800-63B minimum for a password used on its own). Anyone who copies the file can guess passphrases offline, so the passphrase is all that protects the keys.
- **Challenge, 32 random bytes, valid for 60 seconds, stored in PostgreSQL:** The server makes it with `secrets.token_bytes(32)` and stores it with the username and an expiry time. I store it in the database rather than server memory so it survives a restart and works with more than one server process. It's used up by one `DELETE ... RETURNING` statement, before the signature is checked, so even a failed attempt uses it up. All expiry checks use the database's clock. Each user can have at most 5 open challenges, and expired ones are deleted when new ones are made.
- **What the browser signs, the challenge with a label and the username:** The exact bytes are `msgboard-login-v1\n{username}\n{challenge in Base64}`. The label means a login signature can't be reused as a registration proof, or later as a message signature, because those sign different labels. Including the username ties the signature to one account. Usernames can't contain a newline and the challenge has a fixed length, so these bytes can only be read one way. The server builds the bytes from its own stored values, never from a string the browser sends.
- **Signature check on the server, Python `cryptography` library:** Web Crypto produces a raw 64-byte signature (`r || s`), but `cryptography` expects DER. The server checks the signature is exactly 64 bytes, splits it into r and s, and re-encodes it with `encode_dss_signature` before verifying. A DER signature from somewhere else is rejected.
- **Session after login, opaque token in a cookie:** On a good login, the server makes a random token with `secrets.token_urlsafe(32)` and sets it in a cookie marked `HttpOnly; Secure; SameSite=Strict; Path=/api`. The database stores only the SHA-256 of the token, so a copy of the sessions table can't be used to log in. A session ends after 30 minutes without activity or 8 hours total, whichever comes first, and logging out deletes it. I didn't use a JWT because I already have a database, and a JWT can't be revoked without one. Because of `HttpOnly`, script running in the page can't read the token.
- **Private keys after loading the file, non-extractable, in memory only:** The login page decrypts the key file and imports both keys again with `extractable: false`. They are kept only in a React context, never in `localStorage`, `sessionStorage`, or IndexedDB. Keys in `sessionStorage` would have to be exportable strings, so injected script could copy them and keep them forever. Non-extractable keys in IndexedDB can't be copied, but they stay on disk after the tab is closed. Keys in memory can be used by injected script while the page is open, but can't be copied and are gone when the tab closes. The cost is that reloading the page clears the keys, so the user logs in again.


## How it works

**Creating a user (`/register`):**
1. The user picks a username and a passphrase.
2. The browser generates an RSA-OAEP key pair (encryption) and an ECDSA P-256 key pair (signing).
3. The browser builds the encrypted key file. This happens before registering, so an account never exists without a key file.
4. The browser signs a registration message with the new private signing key and sends the username, both public keys, and that signature to `POST /api/users`.
5. The server checks the key types and the signature, then stores the username and public keys.
6. The browser downloads the key file as `msgboard-{username}.keys.json`.

**Logging in (`/login`):**
1. The user chooses the key file. The page reads the username from it, and the user enters the passphrase.
2. The browser decrypts the key file and imports the private keys as non-extractable.
3. The browser asks for a challenge (`POST /api/login/challenge`). The server stores 32 random bytes for that user and sends them back.
4. The browser signs the labelled message and sends the username, challenge, and signature to `POST /api/login/verify`.
5. The server deletes the challenge (it must exist, belong to this user, and not have expired), checks the signature against the stored public key, and sets the session cookie.
6. The user lands on **Inbox** (`/messages`), which calls `GET /api/me/messages`. It lists the messages sent to the user (see [messaging.md](messaging.md)).


## Security considerations

- Private keys never leave the browser. The server only receives public keys, challenges, and signatures, and it rejects any extra field in a request. Tests check that no private key data is ever sent.
- The key file can only be read with the passphrase, and its header can't be changed without detection.
- A challenge can be tried only once and expires after 60 seconds, so a captured signature can't be replayed.
- Each signature is for one purpose only, because of the label in the signed bytes.
- The API's database role can add users but can't change or delete them. It can delete challenges and sessions, because those are short-lived.
- The database repeats the rules as `CHECK` constraints: username format, exact key sizes (422 bytes for RSA-3072 SPKI, 91 for P-256), 32-byte challenges, and 32-byte token hashes.
- The built app is served with a strict `Content-Security-Policy` (`script-src 'self'`, no inline scripts). If an attacker manages to inject HTML, the browser still won't run their script. API responses have their own CSP (`default-src 'none'`).
- Asking for a challenge for an unknown username returns 404, which shows the name isn't taken. Registration already shows this, so it doesn't leak anything new.


## Limitations

- The Vite dev server (`pnpm dev`) doesn't send the CSP, because hot reload needs an inline script. The CSP applies to `pnpm build` + `pnpm preview`.
- If the user loses the key file or forgets the passphrase, the account can't be recovered. Nobody else has the private keys.
- Reloading the page clears the keys from memory, so the user logs in again.
- Script injected into the page could still use the keys while the page is open, even though it can't copy them. The CSP is what guards against that.
