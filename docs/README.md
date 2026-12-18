# Documentation

These documents explain how Secure Message Board works and why each design choice was made. They are
listed in the order the features were built.

1. [Passphrase encryption](passphrase-encryption.md): encrypting a message with a passphrase in the
   browser (PBKDF2-SHA256 + AES-256-GCM).
2. [Message storage](storage.md): saving cipher text with FastAPI and PostgreSQL, with validation at
   every layer and a least-privilege database role.
3. [Users, keys, and login](user-keys.md): RSA-OAEP and ECDSA key pairs, the encrypted key file,
   challenge-response login, and sessions.
4. [Direct messages](messaging.md): hybrid encryption, signatures, key fingerprints, and known
   limitations.

Reference:

- [API reference](api.md): every endpoint, with request and response formats.
- [Testing](testing.md): what the front-end and server tests check.
