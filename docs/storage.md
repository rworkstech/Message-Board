# Message storage

## Why I chose my message storage

- **Server stack, FastAPI:** We are using Python, and FastAPI checks every request against a Pydantic model before my code runs. The server never decrypts, so it doesn't affect the crypto.
- **Database, PostgreSQL:** A relational database with real column types, `BYTEA` for binary data, and `CHECK` constraints. It runs in Docker and only listens on localhost.
- **Database access, psycopg with parameterized queries:** There is one table and two queries, so plain SQL is easy to read. Every value is passed as a `%s` parameter, separate from the SQL text, so input can't change the query (no SQL injection).
- **Message index, user provided or random:** The user can choose a memorable index. If they leave it blank, the server makes a random 128-bit one with `secrets.token_urlsafe`, which can't be guessed. I didn't use sequential numbers because anyone could list every message by counting. A taken index returns 409 and is never overwritten.
- **How the cipher text is stored, separate binary columns:** The server decodes the Base64 and stores salt, IV, and cipher text as `BYTEA`, with version, KDF, and iteration count in their own columns. Decoding lets the server check exact byte lengths, and the JSON is rebuilt the same way when a message is looked up.
- **What the server accepts:** Index of 1–64 characters, only letters, numbers, `-` and `_`. Salt exactly 16 bytes, IV exactly 12, cipher text 16 bytes to 64 KiB. Version 1, KDF `PBKDF2-SHA256`, iterations between 100,000 and 2,000,000. No extra fields, and the whole request must be 100 KB or less.


## How it works
1. The browser encrypts the message, as described in [passphrase-encryption.md](passphrase-encryption.md).
2. When the user clicks **Save**, the browser sends only the version, KDF, iteration count, salt, IV, and cipher text, plus the index if the user typed one.
3. The server checks the request, decodes the Base64, and stores the bytes. It replies with the index.
4. On the **Look up** page, the browser asks for a message by its index. The server rebuilds the same JSON and sends it back.
5. The user enters the passphrase, and the browser decrypts the message. The server is never involved in decryption.


## Storage security considerations
- Only the cipher text, salt, and IV go to the server. The passphrase and plaintext never leave the browser, and the server rejects any extra field, such as a passphrase sent by mistake.
- The API connects as `msgboard_app`, a role that can only `SELECT` and `INSERT` on the messages table. Even if the API were compromised, it couldn't edit, delete, or drop anything.
- The database repeats the API's rules as `CHECK` constraints, so bad data can't be stored even if the API has a bug.
- The size of each request is checked before it is read in full, so a huge upload is rejected early.
- Database passwords live in `.env`, which git ignores.
- Error responses don't echo the submitted input, and API responses are sent with `Cache-Control: no-store`.
- Anyone who knows an index can download that cipher text, so the security still depends on a strong passphrase. A random index makes messages much harder to find.
