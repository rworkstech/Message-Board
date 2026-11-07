Members: Ricardo Ruiz

# Secure Message Board

## Requirements

- [Node.js](https://nodejs.org/) 20 or newer
- [pnpm](https://pnpm.io/installation): install it with `npm install -g pnpm` or `corepack enable`

## How to run

```bash
pnpm install
pnpm dev
```

Then open the URL Vite prints (usually http://localhost:5173).

- **Encrypt page** (`/encrypt`): enter a passphrase and plaintext, then click **Encrypt**. Copy the JSON output.
- **Decrypt page** (`/decrypt`): paste the JSON and enter the same passphrase, then click **Decrypt**.

> Web Crypto only works in a secure context, so use `localhost` or HTTPS. Opening `index.html` directly from the file system will not work.

## Testing

```bash
pnpm test         # run the crypto tests once
pnpm test:watch   # rerun them when files change
```

The tests in [src/crypto.test.js](src/crypto.test.js) check:

- the message format
- that decrypting returns the original plaintext, including Unicode
- that every message gets a new salt and IV
- that a wrong passphrase or a tampered message is rejected
- that malformed input is rejected