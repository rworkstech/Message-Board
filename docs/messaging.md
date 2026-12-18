# Direct messages between users

## Why I chose my crypto solution for message passing

- **Hybrid encryption, AES-256-GCM for the message and RSA-OAEP to send the key:** RSA-OAEP-3072 with SHA-256 can only encrypt 318 bytes, and it is slow, so it can't encrypt the message itself. Instead the browser makes a new random AES-256 key for every message, encrypts the message with AES-GCM, and then encrypts ("wraps") only that 32-byte key with the recipient's RSA public key. AES-GCM is fast for any length and authenticated, the same cipher I already use for passphrase messages and the key file.
- **Key wrapping, Web Crypto `wrapKey` and `unwrapKey`:** The sender wraps the AES key with `wrapKey`, so it is never exported as bytes in JavaScript. The recipient unwraps it with `unwrapKey` as a non-extractable key that can only decrypt. After unwrapping, the browser checks the key really is 256 bits, because a raw import takes its size from the bytes and a sender could have wrapped a weaker 128-bit key.
- **A new key and IV for every message:** Each message gets its own random AES key and a random 12-byte IV from `crypto.getRandomValues`. Because the key is never reused, an IV can never repeat under the same key, which is the one thing that breaks AES-GCM.
- **Signatures, ECDSA P-256 with SHA-256:** Anyone can encrypt to Bob with his public key, so encryption alone doesn't say who sent the message. The sender signs every field with their ECDSA private key from the key file: the bytes are `msgboard-dm-v1`, id, sender, recipient, wrapped key, IV, and cipher text, one per line. The label keeps a message signature from being reused as a login or registration signature, which sign different labels. None of the fields can contain a newline, so the bytes can only be read one way.
- **Sign after encrypting, and bind the names into AES-GCM:** The signature covers the cipher text, so the recipient can check it before decrypting anything. On its own, that would let someone copy Alice's cipher text, strip her signature, and sign it as their own. To stop that, the id, sender, and recipient are also passed to AES-GCM as additional data. A message relabeled with a different sender or recipient fails to decrypt, even with a valid signature.
- **Message id, 128 random bits chosen by the sender's browser:** The id is in the signed bytes, so it can't be changed. It is the table's primary key, so the same signed message can't be stored twice (409). Ids are random hex, so nobody can guess the ids of other people's messages.
- **Same keys as login:** Messages use the RSA-OAEP and ECDSA key pairs each user already makes at registration (see [user-keys.md](user-keys.md)), so there is nothing new to generate, store, or back up.
- **Key fingerprints, SHA-256 of both public keys:** The server hands out public keys, so a dishonest server could hand out its own key instead of Bob's and read his messages. The Send page shows the recipient's fingerprint and **Inbox** shows your own, so two users can compare them outside the app, in person or over another channel. Before showing your own fingerprint, the browser checks that the keys the server publishes for you really match your key file (it wraps and unwraps a test key, and signs and verifies a test challenge).


## Why it works for my application

- The server can't read any message. It stores only the wrapped key, IV, cipher text, and signature, and only the recipient's browser has the private key that unwraps the AES key.
- The recipient doesn't have to be online. The sender only needs the recipient's public key, which the server already has from registration.
- The recipient can prove who sent a message, and that nothing was changed on the way or in the database.
- Everything still runs on Web Crypto, which is built into the browser, with no extra crypto library to trust. The server uses Python's `cryptography` library only to check signatures, the same way it already checks login.
- Storage follows the same pattern as the rest of the app: the server decodes the Base64, checks exact lengths, and stores bytes in `BYTEA` columns with `CHECK` constraints.
- The version number in every message lets me change the scheme later without breaking old messages.


## How it works

**Sending (`/send`, logged in):**

1. The user types a recipient and clicks **Find user**. The browser gets their public keys from `GET /api/users/{username}/keys`, checks they are exactly RSA-3072 with e = 65537 and ECDSA P-256, and shows the fingerprint.
2. The user types a message and clicks **Encrypt and send**. The browser makes a random id, AES-256 key, and IV, encrypts the message with the id, sender, and recipient as additional data, wraps the AES key with the recipient's RSA key, and signs every field.
3. The browser sends `v`, `id`, `recipient`, `wrappedKey`, `iv`, `ct`, and `signature` to `POST /api/direct-messages`. There is no sender field.
4. The server takes the sender from the session cookie, rebuilds the signed bytes from its own values, and checks the signature with the sender's stored key. Only then does it store the message.

**Reading (`/messages`, logged in):**

1. The page lists messages sent to the user (sender and time) from `GET /api/me/messages`.
2. **Open** gets the full message from `GET /api/me/messages/{id}` and the sender's public keys.
3. The browser checks that the message is addressed to this user and that the signature matches the sender's key. If not, it stops without decrypting.
4. The browser unwraps the AES key with the user's private key, checks it is 256 bits, and decrypts. AES-GCM checks the tag and the additional data.


## Secure dev considerations

- **The sender always comes from the login.** The request has no sender field, and the server rejects any extra field, so nobody can send a message as someone else. The server also refuses a signature that isn't by the logged-in user's own key, or that names a different recipient.
- **Both sides check the signature.** The server checks it so bad messages never get stored. The recipient's browser checks it again, so a message changed in the database, or by a dishonest server, is still caught.
- **Signature first, then decrypt.** Nothing is unwrapped or decrypted for a message the sender didn't sign.
- **Keys from the server aren't trusted blindly.** The browser rejects public keys of the wrong size or type, so a server can't quietly hand out a weak key, such as RSA-1024.
- **Users can only read their own messages.** The database query only matches messages sent to the logged-in user. A message sent to someone else gets the same 404 as one that doesn't exist, so ids can't be probed.
- **Public key lookup needs a login.** Keys are looked up one name at a time, and there is no endpoint that lists every user.
- **Least-privilege database role.** The API's `msgboard_app` role can only `SELECT` and `INSERT` on `direct_messages`, so even a compromised API can't change or delete messages.
- **The database repeats the rules.** `CHECK` constraints enforce the id format, a 384-byte wrapped key, a 12-byte IV, cipher text of 16 bytes to 64 KiB, and a 64-byte signature. Sender and recipient must be real users. All queries are parameterized.
- **Domain primitives on the server.** Usernames, message ids, and public keys are their own types that check themselves when they are created, and the stores refuse plain strings and bytes. A value that reached the database code has already been checked.
- **Careful decoding.** The plaintext is decoded as strict UTF-8, so bad bytes are an error rather than being quietly replaced. The plaintext bytes are zeroed after use. JavaScript can't guarantee that other copies are wiped, so this is best effort.
- **Tests.** [src/messaging.test.js](../src/messaging.test.js) checks round trips, a new key, IV, and id for every message, that only the recipient can unwrap, that a changed field, forged or re-signed message, wrong sender, or AES-128 key is rejected, that weak or swapped public keys are refused, and that the signed bytes match the server's. [server/tests/test_direct_messages.py](../server/tests/test_direct_messages.py) checks the sender rules, signature checks, that users can only see their own messages, id reuse, and the size and format limits.


## Limitations

- The server can see who sent a message to whom, when, and roughly how long it is. Only the content is hidden.
- There is no forward secrecy. Anyone who gets a user's key file and passphrase can decrypt every message ever sent to that user.
- The fingerprint check only helps if users actually compare fingerprints. Without that, a dishonest server could hand out its own keys.
- A message is wrapped only for the recipient, so the sender can't read their own sent messages again.
- Messages can't be deleted, and any logged-in user can message anyone.


## Ideas for future features

- **Forward secrecy:** Use short-lived ECDH key pairs per conversation, or a ratchet like the Signal protocol, so that stealing today's keys doesn't expose old messages.
- **Remember fingerprints:** Save each contact's fingerprint the first time and warn the user loudly if it ever changes.
- **Sent folder:** Also wrap the AES key with the sender's own public key, so the sender can read what they sent.
- **Group messages:** Encrypt the message once and wrap the AES key separately for each member.
- **Key rotation and revocation:** Let users replace a lost or stolen key file and have old keys marked as revoked.
- **Hide more metadata:** Pad messages to fixed sizes so their length leaks less, and look into "sealed sender" so the server stores less about who talks to whom.
- **Abuse controls:** Rate limits on sending, blocking users, and letting recipients delete messages from their inbox.
