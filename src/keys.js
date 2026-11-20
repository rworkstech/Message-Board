// User key pairs, the encrypted key file, and login signatures. See user-keys-writeup.md.
//
// Private keys never leave the browser. Only the two SPKI public keys are sent to the server.

import { decryptWithPassphrase, encryptWithPassphrase, fromBase64, toBase64 } from "./crypto.js";

export const USERNAME_INPUT_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{2,31}$/;
export const MIN_PASSPHRASE_LENGTH = 15;

export const RSA_PARAMS = {
  name: "RSA-OAEP",
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]), // 65537
  hash: "SHA-256",
};
export const ECDSA_PARAMS = { name: "ECDSA", namedCurve: "P-256" };
const ECDSA_SIGN = { name: "ECDSA", hash: "SHA-256" };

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

/** Generates the two key pairs. They are extractable only so they can be saved to the key file. */
export async function generateKeyPairs() {
  const [encryption, signing] = await Promise.all([
    crypto.subtle.generateKey(RSA_PARAMS, true, ["encrypt", "decrypt"]),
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
  return encoder.encode(`${REGISTER_LABEL}\n${username}\n${encPublicKey}\n${signPublicKey}`);
}

export function loginMessage(username, challengeB64) {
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
  if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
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
      crypto.subtle.importKey("pkcs8", fromBase64(secret.encPrivateKey), RSA_PARAMS, false, [
        "decrypt",
      ]),
      crypto.subtle.importKey("pkcs8", fromBase64(secret.signPrivateKey), ECDSA_PARAMS, false, [
        "sign",
      ]),
    ]);
  } catch {
    throw new Error("The key file's private keys couldn't be loaded.");
  }
  return { username: file.username, encryptKey, signKey };
}
