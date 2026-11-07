Picked React for the FrontEnd: I worked with React more recently so I am the most familiar with it now. 

Picked PBKDF2 for Passphrase to key: It's the only password KDF built into Web Crypto.

Picked SHA-256 for PBKDF2 hash: It's the one OWASP uses when giving the recommendation for 600,000 iterations.

Picked 600,000 iterations: It's recommended by the OWASP, more iterations slower for attacker equals better in my mind.

Picked AES-GCM for Cipher: GCM is authenticated and throws an error instead of returning garbage when a wrong passphrase or tampered ciphertext is sent.

Picked 256 bits for Key length: Gives largest security margin.

Picked 16 random bytes for salt and 12 random bytes IV different for every message for Salt and IV: AES-GCM which I am using uses 12-byte IV.

Picked JSON with Base64 with version number for Encrypted message format: Easy to copy and paste, easy to store in database, and easy to parse.