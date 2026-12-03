// User key pairs, the encrypted key file, and login signatures. See user-keys-writeup.md.
//
// Private keys never leave the browser. Only the two SPKI public keys are sent to the server.

import {
  checkPassphrase,
  decryptWithPassphrase,
  encryptWithPassphrase,
  fromBase64,
  toBase64,
} from "./crypto.js";

export const USERNAME_INPUT_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{2,31}$/;
// The stored form: what normalizeUsername returns, and what the server and database hold.
// No "m" flag, so "$" only matches at the very end and "alice\n" is rejected.
const USERNAME_STORED_PATTERN = /^[a-z][a-z0-9_-]{2,31}$/;

export const RSA_PARAMS = {
  name: "RSA-OAEP",
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]), // 65537
  hash: "SHA-256",
};
export const ECDSA_PARAMS = { name: "ECDSA", namedCurve: "P-256" };
export const ECDSA_SIGN = { name: "ECDSA", hash: "SHA-256" };

const KEY_FILE_TYPE = "msgboard-keys";
const KEY_FILE_VERSION = 1;
// Labels that say what each signature is for, so one can't be reused as another.
// The server builds exactly the same strings (server/app/keys.py).
const LOGIN_LABEL = "msgboard-login-v1";
const REGISTER_LABEL = "msgboard-register-v1";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Checks a username as typed and returns it lowercased (usernames are case-insensitive).
 * The check runs before lowercasing, so only ASCII letters, digits, _ and - get through.
 */
export function normalizeUsername(input) {
  const trimmed = input.trim();
  if (!USERNAME_INPUT_PATTERN.test(trimmed)) {
    throw new Error(
      "Usernames are 3–32 characters: letters, numbers, - and _, starting with a letter."
    );
  }
  return trimmed.toLowerCase();
}

/** True if username is already in stored form (what normalizeUsername returns). */
export function isStoredUsername(username) {
  return typeof username === "string" && USERNAME_STORED_PATTERN.test(username);
}

/**
 * Throws unless username is in stored form. Used wherever a username goes into signed
 * bytes, the key file, or the session, so an unchecked value (for example one containing
 * "\n") can never get there.
 */
export function requireStoredUsername(username) {
  if (!isStoredUsername(username)) throw new Error("Invalid username.");
}

/**
 * Generates the two key pairs. They are extractable only so they can be saved to the key file.
 * The RSA key only wraps and unwraps message keys (see messaging.js); it never encrypts data.
 */
export async function generateKeyPairs() {
  const [encryption, signing] = await Promise.all([
    crypto.subtle.generateKey(RSA_PARAMS, true, ["wrapKey", "unwrapKey"]),
    crypto.subtle.generateKey(ECDSA_PARAMS, true, ["sign", "verify"]),
  ]);
  return { encryption, signing };
}

/** Both public keys as Base64 SPKI (DER). This is all the server ever receives. */
export async function exportPublicKeys(pairs) {
  const [enc, sign] = await Promise.all([
    crypto.subtle.exportKey("spki", pairs.encryption.publicKey),
    crypto.subtle.exportKey("spki", pairs.signing.publicKey),
  ]);
  return { encPublicKey: toBase64(new Uint8Array(enc)), signPublicKey: toBase64(new Uint8Array(sign)) };
}

export function registrationMessage(username, encPublicKey, signPublicKey) {
  requireStoredUsername(username);
  return encoder.encode(`${REGISTER_LABEL}\n${username}\n${encPublicKey}\n${signPublicKey}`);
}

export function loginMessage(username, challengeB64) {
  requireStoredUsername(username);
  return encoder.encode(`${LOGIN_LABEL}\n${username}\n${challengeB64}`);
}

/** ECDSA P-256 / SHA-256. Web Crypto returns the raw 64-byte r || s form. Returns Base64. */
export async function sign(privateKey, bytes) {
  return toBase64(new Uint8Array(await crypto.subtle.sign(ECDSA_SIGN, privateKey, bytes)));
}

// The header fields are bound to the cipher text as AES-GCM additional data, so the
// username in the file can't be changed without decryption failing.
function keyFileAad(username) {
  return encoder.encode(`${KEY_FILE_TYPE}\n${KEY_FILE_VERSION}\n${username}`);
}

/**
 * Builds the key file: both private keys as PKCS#8, encrypted with the passphrase
 * (PBKDF2-SHA256 600,000 iterations, AES-256-GCM). Returns a JSON string.
 */
export async function createKeyFile(username, pairs, passphrase) {
  requireStoredUsername(username);
  // encryptWithPassphrase checks this too; checking first means the private keys are never
  // exported for a passphrase that will be refused.
  checkPassphrase(passphrase);
  const [enc, sign] = await Promise.all([
    crypto.subtle.exportKey("pkcs8", pairs.encryption.privateKey),
    crypto.subtle.exportKey("pkcs8", pairs.signing.privateKey),
  ]);
  const secret = encoder.encode(
    JSON.stringify({
      encPrivateKey: toBase64(new Uint8Array(enc)),
      signPrivateKey: toBase64(new Uint8Array(sign)),
    })
  );
  const fields = await encryptWithPassphrase(passphrase, secret, keyFileAad(username));
  secret.fill(0); // best effort; JavaScript can't guarantee other copies are wiped

  return JSON.stringify(
    { type: KEY_FILE_TYPE, v: KEY_FILE_VERSION, username, ...fields },
    null,
    2
  );
}

/** Reads the username from a key file without decrypting it. Throws if it isn't a key file. */
export function readKeyFileHeader(fileText) {
  let file;
  try {
    file = JSON.parse(fileText);
  } catch {
    throw new Error("That file isn't a key file (it isn't valid JSON).");
  }
  if (file?.type !== KEY_FILE_TYPE) throw new Error("That file isn't a Message Board key file.");
  if (file.v !== KEY_FILE_VERSION) throw new Error(`Unsupported key file version: ${file.v}`);
  if (typeof file.username !== "string") throw new Error("The key file has no username.");
  if (!isStoredUsername(file.username)) throw new Error("The key file's username isn't valid.");
  return file;
}

/**
 * Decrypts the key file and imports both private keys as non-extractable CryptoKeys.
 * After this, page scripts can use the keys but can never read their bytes.
 */
export async function loadKeyFile(fileText, passphrase) {
  const file = readKeyFileHeader(fileText);
  const plaintext = await decryptWithPassphrase(passphrase, file, keyFileAad(file.username), "key file");

  let secret;
  try {
    secret = JSON.parse(decoder.decode(plaintext));
  } catch {
    throw new Error("The key file's contents are damaged.");
  } finally {
    plaintext.fill(0);
  }

  let encryptKey, signKey;
  try {
    [encryptKey, signKey] = await Promise.all([
      // unwrapKey only: it can turn a wrapped message key into a non-extractable AES key,
      // but can't be used to decrypt arbitrary data and hand the bytes to page scripts.
      crypto.subtle.importKey("pkcs8", fromBase64(secret.encPrivateKey), RSA_PARAMS, false, [
        "unwrapKey",
      ]),
      crypto.subtle.importKey("pkcs8", fromBase64(secret.signPrivateKey), ECDSA_PARAMS, false, [
        "sign",
      ]),
    ]);
  } catch {
    throw new Error("The key file's private keys couldn't be loaded.");
  }
  return makeSession({ username: file.username, encryptKey, signKey });
}

function isPrivateKey(key, algorithmName, usages) {
  return (
    key instanceof CryptoKey &&
    key.type === "private" &&
    key.extractable === false &&
    key.algorithm?.name === algorithmName &&
    key.usages.length === usages.length &&
    usages.every((u) => key.usages.includes(u))
  );
}

/**
 * The logged-in session entity: { username, encryptKey, signKey }. encryptKey is the private
 * half of the encryption key pair, and it can only unwrap message keys.
 *
 * It can only be made in a valid state: a stored-form username and two non-extractable
 * private keys of exactly the right kind, each allowed to do only its one job. The result
 * is frozen, so no component can change the username or swap a key afterwards.
 */
export function makeSession({ username, encryptKey, signKey }) {
  requireStoredUsername(username);
  if (
    !isPrivateKey(encryptKey, RSA_PARAMS.name, ["unwrapKey"]) ||
    encryptKey.algorithm.modulusLength !== RSA_PARAMS.modulusLength ||
    encryptKey.algorithm.hash?.name !== RSA_PARAMS.hash
  ) {
    throw new Error("The session needs a non-extractable RSA-OAEP 3072 private key.");
  }
  if (
    !isPrivateKey(signKey, ECDSA_PARAMS.name, ["sign"]) ||
    signKey.algorithm.namedCurve !== ECDSA_PARAMS.namedCurve
  ) {
    throw new Error("The session needs a non-extractable ECDSA P-256 private key.");
  }
  return Object.freeze({ username, encryptKey, signKey });
}
