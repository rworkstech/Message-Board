// Browser-side encryption using the Web Crypto API (crypto.subtle).
// Parameters match the choices in docs/passphrase-encryption.md.

const VERSION = 1;
export const KDF_NAME = "PBKDF2-SHA256";
const PBKDF2_HASH = "SHA-256";
const ITERATIONS = 600_000; // OWASP recommendation for PBKDF2-SHA-256
// Same range the server and database accept (server/app/domain.py). The floor stops a crafted
// message from getting the page to accept a near-zero work factor; the cap stops one from
// freezing the page.
const MIN_ITERATIONS = 100_000;
const MAX_ITERATIONS = 2_000_000;
const KEY_LENGTH = 256; // AES-256
const SALT_BYTES = 16;
const IV_BYTES = 12; // standard AES-GCM IV size

// One rule for every passphrase that encrypts something: messages and the key file.
// 15 characters is the NIST SP 800-63B minimum for a password used on its own. Anyone who can
// download the cipher text can guess passphrases offline, so a short one isn't allowed.
export const MIN_PASSPHRASE_LENGTH = 15;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Throws unless the passphrase is a string of at least MIN_PASSPHRASE_LENGTH characters. */
export function checkPassphrase(passphrase) {
  if (typeof passphrase !== "string" || [...passphrase].length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
}

export function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function fromBase64(str) {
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

function gcmParams(iv, aad) {
  return aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
}

/**
 * Encrypts bytes with a key derived from the passphrase.
 * aad (optional) is authenticated but not encrypted: decryption fails unless the same aad is given.
 * Returns { kdf, iter, salt, iv, ct } with Base64 fields.
 */
export async function encryptWithPassphrase(passphrase, plaintextBytes, aad) {
  // Checked here, at the one place everything is encrypted, so no page can skip it.
  checkPassphrase(passphrase);
  // A fresh random salt and IV every time.
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(passphrase, salt, ITERATIONS);

  // Result is the ciphertext with the 16-byte GCM authentication tag appended.
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(gcmParams(iv, aad), key, plaintextBytes)
  );

  return {
    kdf: KDF_NAME,
    iter: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ct: toBase64(ciphertext),
  };
}

/**
 * Checks and decrypts { kdf, iter, salt, iv, ct } from encryptWithPassphrase. Returns the bytes.
 * Throws if the fields are malformed, the passphrase is wrong, or anything was tampered with.
 */
export async function decryptWithPassphrase(passphrase, fields, aad, what = "message") {
  if (fields.kdf !== KDF_NAME) throw new Error(`Unsupported KDF: ${fields.kdf}`);
  // Decrypting has no passphrase-length check, so messages saved before the rule still open.
  if (
    !Number.isInteger(fields.iter) ||
    fields.iter < MIN_ITERATIONS ||
    fields.iter > MAX_ITERATIONS
  ) {
    throw new Error("Invalid iteration count.");
  }
  if (
    typeof fields.salt !== "string" ||
    typeof fields.iv !== "string" ||
    typeof fields.ct !== "string"
  ) {
    throw new Error(`The ${what} is missing salt, iv, or ct.`);
  }

  let salt, iv, ciphertext;
  try {
    salt = fromBase64(fields.salt);
    iv = fromBase64(fields.iv);
    ciphertext = fromBase64(fields.ct);
  } catch {
    throw new Error(`The ${what} contains invalid Base64.`);
  }
  if (salt.length !== SALT_BYTES) throw new Error("Invalid salt length.");
  if (iv.length !== IV_BYTES) throw new Error("Invalid IV length.");

  const key = await deriveKey(passphrase, salt, fields.iter);

  try {
    return new Uint8Array(await crypto.subtle.decrypt(gcmParams(iv, aad), key, ciphertext));
  } catch {
    // AES-GCM authentication failed. We deliberately don't say which of the two causes it was.
    throw new Error(`Decryption failed: wrong passphrase or the ${what} was tampered with.`);
  }
}

/**
 * Encrypts plaintext with a key derived from the passphrase.
 * Returns a JSON string containing everything needed to decrypt it.
 */
export async function encryptMessage(passphrase, plaintext) {
  const fields = await encryptWithPassphrase(passphrase, encoder.encode(plaintext));
  return JSON.stringify({ v: VERSION, ...fields }, null, 2);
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
  return decoder.decode(await decryptWithPassphrase(passphrase, msg));
}
