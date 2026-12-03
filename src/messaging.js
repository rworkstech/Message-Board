// End-to-end encrypted messages between users (hybrid encryption).
//
// Sending, all in the sender's browser:
//   1. a new random AES-256-GCM key and a new random 12-byte IV for every message
//   2. the message is encrypted with that key. The id, sender, and recipient are bound to the
//      cipher text as additional data, so it can't be relabeled
//   3. the AES key is wrapped with the recipient's RSA-OAEP public key (wrapKey)
//   4. every field is signed with the sender's ECDSA private key
// Receiving, all in the recipient's browser:
//   1. check the signature with the sender's public key, before anything else is done
//   2. unwrap the AES key with the recipient's private key (unwrapKey). The AES key comes back
//      non-extractable, so its bytes never appear in JavaScript
//   3. decrypt and check the AES-GCM tag
//
// The server only ever gets the wrapped key, IV, cipher text, and signature.

import { fromBase64, toBase64 } from "./crypto.js";
import {
  ECDSA_PARAMS,
  ECDSA_SIGN,
  RSA_PARAMS,
  isStoredUsername,
  requireStoredUsername,
  sign,
} from "./keys.js";

export const DM_VERSION = 1;
// Says what the signature is for, so it can't be confused with a login or registration
// signature. The server builds exactly the same bytes (server/app/keys.py).
const DM_LABEL = "msgboard-dm-v1";
const AES_PARAMS = { name: "AES-GCM", length: 256 };
const RSA_WRAP = { name: "RSA-OAEP" }; // the hash (SHA-256) comes from the key itself
const IV_BYTES = 12;
const ID_BYTES = 16;
const WRAPPED_KEY_BYTES = RSA_PARAMS.modulusLength / 8; // 384
const SIGNATURE_BYTES = 64;
const GCM_TAG_BYTES = 16;
const CT_MAX_BYTES = 64 * 1024; // same limit as the server and the database
export const MAX_MESSAGE_BYTES = CT_MAX_BYTES - GCM_TAG_BYTES;
export const MESSAGE_ID_PATTERN = /^[0-9a-f]{32}$/;
const RSA_SPKI_BYTES = 422;
const EC_SPKI_BYTES = 91;

const encoder = new TextEncoder();
// fatal: invalid UTF-8 is an error rather than being quietly replaced.
const decoder = new TextDecoder("utf-8", { fatal: true });

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** 128 random bits as 32 lowercase hex characters. */
export function newMessageId() {
  return toHex(crypto.getRandomValues(new Uint8Array(ID_BYTES)));
}

function requireMessageId(id) {
  if (typeof id !== "string" || !MESSAGE_ID_PATTERN.test(id)) {
    throw new Error("Invalid message id.");
  }
}

/** Decodes Base64 and checks the length. Throws a readable error for anything else. */
function decodeField(value, name, minBytes, maxBytes = minBytes) {
  let bytes;
  try {
    if (typeof value !== "string") throw new Error();
    bytes = fromBase64(value);
  } catch {
    throw new Error(`The message's ${name} isn't valid Base64.`);
  }
  if (bytes.length < minBytes || bytes.length > maxBytes) {
    throw new Error(`The message's ${name} has the wrong length.`);
  }
  return bytes;
}

/**
 * The bytes the sender signs: every field except the signature, one per line.
 * None of the values can contain "\n", so the layout is unambiguous.
 */
export function messageSignedBytes({ id, sender, recipient, wrappedKey, iv, ct }) {
  requireMessageId(id);
  requireStoredUsername(sender);
  requireStoredUsername(recipient);
  for (const field of [wrappedKey, iv, ct]) {
    if (typeof field !== "string") throw new Error("Signed fields must be Base64 strings.");
  }
  return encoder.encode([DM_LABEL, id, sender, recipient, wrappedKey, iv, ct].join("\n"));
}

// The AES-GCM additional data. Decryption fails unless the id, sender, and recipient are the
// ones the sender encrypted with. This matters even with the signature: without it, someone
// who copied Alice's cipher text could sign it with their own key and pass it off as theirs.
function messageAad(id, sender, recipient) {
  return encoder.encode(`${DM_LABEL}\n${id}\n${sender}\n${recipient}`);
}

/**
 * Short, readable fingerprint of a user's two public keys (SHA-256 of both SPKIs), for
 * comparing outside the app: "a1b2 c3d4 …". The SPKIs are fixed-length, so joining them is
 * unambiguous.
 */
export async function keyFingerprint(encSpki, signSpki) {
  const joined = new Uint8Array(encSpki.length + signSpki.length);
  joined.set(encSpki, 0);
  joined.set(signSpki, encSpki.length);
  const hex = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", joined)));
  return hex.match(/.{4}/g).join(" ");
}

/**
 * Imports another user's public keys, as returned by the server, and checks they are exactly
 * the kind registration allows. A server that handed out a weaker key (say RSA-1024) is caught
 * here. Returns a frozen { username, encKey, signKey, fingerprint }.
 */
export async function importUserKeys({ username, encPublicKey, signPublicKey }) {
  if (!isStoredUsername(username)) throw new Error("The server sent an invalid username.");
  let encSpki, signSpki;
  try {
    encSpki = fromBase64(encPublicKey);
    signSpki = fromBase64(signPublicKey);
  } catch {
    throw new Error("The server sent public keys that aren't valid Base64.");
  }
  if (encSpki.length !== RSA_SPKI_BYTES || signSpki.length !== EC_SPKI_BYTES) {
    throw new Error("The server sent public keys of the wrong size.");
  }

  let encKey, signKey;
  try {
    [encKey, signKey] = await Promise.all([
      crypto.subtle.importKey("spki", encSpki, RSA_PARAMS, false, ["wrapKey"]),
      crypto.subtle.importKey("spki", signSpki, ECDSA_PARAMS, false, ["verify"]),
    ]);
  } catch {
    throw new Error("The server sent public keys that couldn't be loaded.");
  }
  const exponent = [...encKey.algorithm.publicExponent].join(",");
  if (encKey.algorithm.modulusLength !== RSA_PARAMS.modulusLength || exponent !== "1,0,1") {
    throw new Error("The server sent an encryption key that isn't RSA-3072 with e = 65537.");
  }
  const fingerprint = await keyFingerprint(encSpki, signSpki);
  return Object.freeze({ username, encKey, signKey, fingerprint });
}

/**
 * Checks that the public keys the server publishes for the logged-in user really belong to
 * the private keys in their key file: it wraps a test key with the published encryption key
 * and unwraps it with the private one, and signs test bytes and checks them with the published
 * signing key. If this passes, the fingerprint shown for the user is really theirs, and they
 * can compare it with what other people see.
 */
export async function publishedKeysMatchSession(session, ownKeys) {
  if (ownKeys.username !== session.username) return false;
  try {
    const testKey = await crypto.subtle.generateKey(AES_PARAMS, true, ["encrypt"]);
    const wrapped = await crypto.subtle.wrapKey("raw", testKey, ownKeys.encKey, RSA_WRAP);
    const unwrapped = await crypto.subtle.unwrapKey(
      "raw",
      wrapped,
      session.encryptKey,
      RSA_WRAP,
      AES_PARAMS,
      false,
      ["decrypt"]
    );
    // The unwrapped key must really be the same key: it must decrypt what the original made.
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const probe = crypto.getRandomValues(new Uint8Array(16));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, testKey, probe);
    const back = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, unwrapped, ct));
    if (toHex(back) !== toHex(probe)) return false;

    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signature = await crypto.subtle.sign(ECDSA_SIGN, session.signKey, challenge);
    return await crypto.subtle.verify(ECDSA_SIGN, ownKeys.signKey, signature, challenge);
  } catch {
    return false;
  }
}

/**
 * Encrypts and signs a message from the logged-in user to recipientKeys.username.
 * Returns exactly the fields the server stores: { v, id, recipient, wrappedKey, iv, ct,
 * signature }. There is no sender field: the server takes the sender from the login.
 */
export async function encryptDirectMessage(session, recipientKeys, plaintext) {
  const sender = session.username;
  const recipient = recipientKeys.username;
  requireStoredUsername(sender);
  requireStoredUsername(recipient);
  if (typeof plaintext !== "string" || plaintext.length === 0) {
    throw new Error("Type a message first.");
  }
  const bytes = encoder.encode(plaintext);
  if (bytes.length > MAX_MESSAGE_BYTES) {
    throw new Error(`The message is too long (over ${MAX_MESSAGE_BYTES / 1024} KiB).`);
  }

  const id = newMessageId();
  // Extractable only because wrapKey needs to read it. It is never exported any other way,
  // and it is dropped when this function returns.
  const messageKey = await crypto.subtle.generateKey(AES_PARAMS, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: messageAad(id, sender, recipient) },
      messageKey,
      bytes
    )
  );
  bytes.fill(0); // best effort; JavaScript can't guarantee other copies are wiped
  const wrappedKey = new Uint8Array(
    await crypto.subtle.wrapKey("raw", messageKey, recipientKeys.encKey, RSA_WRAP)
  );

  const fields = {
    v: DM_VERSION,
    id,
    recipient,
    wrappedKey: toBase64(wrappedKey),
    iv: toBase64(iv),
    ct: toBase64(ct),
  };
  const signature = await sign(session.signKey, messageSignedBytes({ ...fields, sender }));
  return { ...fields, signature };
}

/**
 * Checks and decrypts a message sent to the logged-in user. senderKeys must be the public keys
 * of message.sender. Returns the plaintext.
 *
 * Throws, without decrypting, if the message isn't addressed to this user, or if the signature
 * isn't by the sender's key. Throws if the wrapped key or cipher text was changed.
 */
export async function decryptDirectMessage(session, message, senderKeys) {
  if (message?.v !== DM_VERSION) throw new Error(`Unsupported message version: ${message?.v}`);
  requireMessageId(message.id);
  if (!isStoredUsername(message.sender) || !isStoredUsername(message.recipient)) {
    throw new Error("The message has an invalid sender or recipient.");
  }
  if (message.recipient !== session.username) {
    throw new Error("This message isn't addressed to you.");
  }
  if (senderKeys.username !== message.sender) {
    throw new Error("Those aren't the sender's keys.");
  }
  const wrappedKey = decodeField(message.wrappedKey, "wrapped key", WRAPPED_KEY_BYTES);
  const iv = decodeField(message.iv, "IV", IV_BYTES);
  const ct = decodeField(message.ct, "cipher text", GCM_TAG_BYTES, CT_MAX_BYTES);
  const signature = decodeField(message.signature, "signature", SIGNATURE_BYTES);

  // 1. Signature first. Nothing is unwrapped or decrypted for a message the sender didn't sign.
  const signedOk = await crypto.subtle.verify(
    ECDSA_SIGN,
    senderKeys.signKey,
    signature,
    messageSignedBytes(message)
  );
  if (!signedOk) {
    throw new Error(
      `The signature doesn't match ${message.sender}'s signing key. The message may have been forged or changed.`
    );
  }

  // 2. Unwrap the message key. It comes back non-extractable and can only decrypt.
  let messageKey;
  try {
    messageKey = await crypto.subtle.unwrapKey(
      "raw",
      wrappedKey,
      session.encryptKey,
      RSA_WRAP,
      AES_PARAMS,
      false,
      ["decrypt"]
    );
  } catch {
    throw new Error("The message key couldn't be unwrapped. It wasn't encrypted to your key.");
  }
  // A raw import takes the size from the bytes, so a sender could have wrapped a 128-bit key.
  if (messageKey.algorithm.length !== AES_PARAMS.length) {
    throw new Error("The message key isn't AES-256.");
  }

  // 3. Decrypt. AES-GCM checks the tag and the additional data.
  let plaintext;
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: messageAad(message.id, message.sender, message.recipient),
        },
        messageKey,
        ct
      )
    );
  } catch {
    throw new Error("Decryption failed: the message was changed or relabeled.");
  }
  try {
    return decoder.decode(plaintext);
  } catch {
    throw new Error("The message isn't valid text.");
  } finally {
    plaintext.fill(0);
  }
}
