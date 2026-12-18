# Passphrase encryption

## Why I chose my crypto

- **Front end, React:** I worked with React more recently so I am the most familiar with it now.
- **Passphrase to key, PBKDF2:** It's the only password KDF built into Web Crypto.
- **PBKDF2 hash, SHA-256:** It's the one OWASP uses when giving the recommendation for 600,000 iterations.
- **Iteration count, 600,000:** It's recommended by the OWASP, more iterations slower for attacker equals better in my mind.
- **Cipher, AES-GCM:** GCM is authenticated and throws an error instead of returning garbage when a wrong passphrase or tampered ciphertext is sent.
- **Key length, 256 bits:** Gives largest security margin.
- **Salt and IV, 16 random bytes for salt and 12 random bytes for IV, different for every message:** AES-GCM which I am using uses 12-byte IV. The salt is to prevent rainbow table attacks
- **Encrypted message format, JSON with Base64 and a version number:** Easy to copy and paste, easy to store in database, and easy to parse.

## Why it works for my application
- All crypto runs in the browser, so the passphrase and plaintext never reach a server.
- Web Crypto is built into browsers, so there's no extra library to trust.
- The JSON output holds everything needed to decrypt, and can go straight into a database later.
- The version number lets me change settings without breaking old messages.


## Secure dev considerations
- A new random salt and IV for every message, from crypto.getRandomValues.
- The key is non-extractable, so JavaScript can't read it.
- Decryption checks the input and caps iterations, so bad or fake messages are rejected.
- A wrong passphrase and tampering show the same error, so attackers learn nothing.


## Ideas for future features
- Store only ciphertext on the server.
- RSA-OAEP key pairs, so users can message each other without sharing a passphrase.
- ECDSA signatures, to prove who sent a message.
- A passphrase strength meter.