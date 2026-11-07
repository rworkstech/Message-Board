// Browser-side encryption using the Web Crypto API (crypto.subtle).
// Parameters match the choices in writeup.md.

const VERSION = 1;
const KDF_NAME = "PBKDF2-SHA256";
const PBKDF2_HASH = "SHA-256";
const ITERATIONS = 600_000; // OWASP recommendation for PBKDF2-SHA-256
const MAX_ITERATIONS = 2_000_000; // cap on decrypt so a crafted message can't freeze the page
const KEY_LENGTH = 256; // AES-256
const SALT_BYTES = 16;
const IV_BYTES = 12; // standard AES-GCM IV size

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromBase64(str) {
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function deriveKey(passphrase, salt, iterations) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: PBKDF2_HASH, salt, iterations },
    baseKey,
    { name: "AES-GCM", length: KEY_LENGTH },
    false, // non-extractable: the AES key can't be read back out by JavaScript
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts plaintext with a key derived from the passphrase.
 * Returns a JSON string containing everything needed to decrypt it.
 */
export async function encryptMessage(passphrase, plaintext) {
  // A fresh random salt and IV for every message.
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(passphrase, salt, ITERATIONS);

  // Result is the ciphertext with the 16-byte GCM authentication tag appended.
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(plaintext))
  );

  return JSON.stringify(
    {
      v: VERSION,
      kdf: KDF_NAME,
      iter: ITERATIONS,
      salt: toBase64(salt),
      iv: toBase64(iv),
      ct: toBase64(ciphertext),
    },
    null,
    2
  );
}

/**
 * Decrypts a message produced by encryptMessage.
 * Throws if the message is malformed, the passphrase is wrong, or the message was tampered with.
 */
export async function decryptMessage(passphrase, messageJson) {
  let msg;
  try {
    msg = JSON.parse(messageJson);
  } catch {
    throw new Error("The encrypted message is not valid JSON.");
  }

  if (msg?.v !== VERSION) throw new Error(`Unsupported message version: ${msg?.v}`);
  if (msg.kdf !== KDF_NAME) throw new Error(`Unsupported KDF: ${msg.kdf}`);
  if (!Number.isInteger(msg.iter) || msg.iter < 1 || msg.iter > MAX_ITERATIONS) {
    throw new Error("Invalid iteration count.");
  }
  if (typeof msg.salt !== "string" || typeof msg.iv !== "string" || typeof msg.ct !== "string") {
    throw new Error("Message is missing salt, iv, or ct.");
  }

  let salt, iv, ciphertext;
  try {
    salt = fromBase64(msg.salt);
    iv = fromBase64(msg.iv);
    ciphertext = fromBase64(msg.ct);
  } catch {
    throw new Error("Message contains invalid Base64.");
  }
  if (iv.length !== IV_BYTES) throw new Error("Invalid IV length.");

  const key = await deriveKey(passphrase, salt, msg.iter);

  try {
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    return decoder.decode(plaintext);
  } catch {
    // AES-GCM authentication failed. We deliberately don't say which of the two causes it was.
    throw new Error("Decryption failed: wrong passphrase or the message was tampered with.");
  }
}
