// Talks to the FastAPI server. Only the encrypted message (version, KDF, iteration count,
// salt, IV, and cipher text) is ever sent. The passphrase and plaintext stay in the browser.

export const INDEX_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

function checkIndex(index) {
  if (!INDEX_PATTERN.test(index)) {
    throw new Error("Index must be 1–64 characters: letters, numbers, - or _.");
  }
}

async function postJson(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function readError(res, fallback) {
  try {
    const body = await res.json();
    if (typeof body.detail === "string") return body.detail;
  } catch {
    // ignore, use the fallback below
  }
  return fallback;
}

/**
 * Saves an encrypted message (the JSON string from encryptMessage) to the server.
 * If index is empty, the server generates a random one. Resolves to the saved index.
 */
export async function saveMessage(encryptedJson, index = "") {
  const parsed = JSON.parse(encryptedJson);
  // Build the payload field by field so nothing else can slip in.
  const message = {
    v: parsed.v,
    kdf: parsed.kdf,
    iter: parsed.iter,
    salt: parsed.salt,
    iv: parsed.iv,
    ct: parsed.ct,
  };
  const trimmed = index.trim();
  if (trimmed) checkIndex(trimmed);

  const res = await postJson("/api/messages", { index: trimmed || null, message });

  if (res.status === 201) return (await res.json()).index;
  if (res.status === 409) throw new Error("That index is already taken. Pick another one.");
  if (res.status === 413) throw new Error("The message is too large to store.");
  if (res.status === 422) throw new Error("The server rejected the message as malformed.");
  throw new Error(await readError(res, `Could not save the message (HTTP ${res.status}).`));
}

/**
 * Looks up an encrypted message by index.
 * Resolves to the encrypted-message JSON string, ready for decryptMessage.
 */
export async function fetchMessage(index) {
  const trimmed = index.trim();
  checkIndex(trimmed);

  const res = await fetch(`/api/messages/${encodeURIComponent(trimmed)}`);
  if (res.status === 200) {
    const { message } = await res.json();
    return JSON.stringify(message, null, 2);
  }
  if (res.status === 404) throw new Error("No message found with that index.");
  throw new Error(await readError(res, `Could not look up the message (HTTP ${res.status}).`));
}

// ---- Users and login (see user-keys-writeup.md) ----

/**
 * Registers a username with its two public keys and a proof signature.
 * Only these four fields are sent. Private keys are never passed to this function.
 */
export async function registerUser({ username, encPublicKey, signPublicKey, proof }) {
  const res = await postJson("/api/users", { username, encPublicKey, signPublicKey, proof });
  if (res.status === 201) return (await res.json()).username;
  if (res.status === 409) throw new Error("That username is already taken. Pick another one.");
  throw new Error(await readError(res, `Could not create the user (HTTP ${res.status}).`));
}

/** Asks the server for a one-time login challenge. Resolves to the Base64 challenge. */
export async function requestChallenge(username) {
  const res = await postJson("/api/login/challenge", { username });
  if (res.status === 200) return (await res.json()).challenge;
  if (res.status === 404) throw new Error("No user with that username.");
  throw new Error(await readError(res, `Could not start the login (HTTP ${res.status}).`));
}

/** Sends the signed challenge. On success the server sets an HttpOnly session cookie. */
export async function verifyLogin(username, challenge, signature) {
  const res = await postJson("/api/login/verify", { username, challenge, signature });
  if (res.status === 200) return (await res.json()).username;
  throw new Error(await readError(res, `Login failed (HTTP ${res.status}).`));
}

/** The error for a 401: callers check err.status and send the user back to the login page. */
function sessionEnded() {
  const err = new Error("Your session has ended. Please log in again.");
  err.status = 401;
  return err;
}

// ---- Direct messages (see messaging.js) ----

const USERNAME_PATTERN = /^[a-z][a-z0-9_-]{2,31}$/;
const MESSAGE_ID_PATTERN = /^[0-9a-f]{32}$/;

/**
 * Looks up one user's public keys (login required). Resolves to
 * { username, encPublicKey, signPublicKey }, ready for importUserKeys.
 */
export async function fetchUserKeys(username) {
  if (!USERNAME_PATTERN.test(username)) throw new Error("Invalid username.");
  const res = await fetch(`/api/users/${encodeURIComponent(username)}/keys`);
  if (res.status === 200) {
    const body = await res.json();
    // The answer must be about the user that was asked for.
    if (body?.username !== username) throw new Error("The server sent keys for the wrong user.");
    return body;
  }
  if (res.status === 401) throw sessionEnded();
  if (res.status === 404) throw new Error(`There's no user called ${username}.`);
  throw new Error(await readError(res, `Could not look up that user (HTTP ${res.status}).`));
}

/**
 * Sends a message from encryptDirectMessage. Only the encrypted fields are sent, never the
 * plaintext or a sender: the server takes the sender from the login. Resolves to the id.
 */
export async function sendDirectMessage(encrypted) {
  const body = {
    v: encrypted.v,
    id: encrypted.id,
    recipient: encrypted.recipient,
    wrappedKey: encrypted.wrappedKey,
    iv: encrypted.iv,
    ct: encrypted.ct,
    signature: encrypted.signature,
  };
  const res = await postJson("/api/direct-messages", body);
  if (res.status === 201) return (await res.json()).id;
  if (res.status === 401) throw sessionEnded();
  if (res.status === 404) throw new Error(`There's no user called ${body.recipient}.`);
  if (res.status === 413) throw new Error("The message is too large to send.");
  throw new Error(await readError(res, `Could not send the message (HTTP ${res.status}).`));
}

/** The logged-in user's inbox: [{ id, sender, sentAt }], newest first. */
export async function fetchMyMessages() {
  const res = await fetch("/api/me/messages");
  if (res.status === 200) return (await res.json()).messages;
  if (res.status === 401) throw sessionEnded();
  throw new Error(await readError(res, `Could not load your messages (HTTP ${res.status}).`));
}

/** One message sent to the logged-in user, with everything needed to check and decrypt it. */
export async function fetchMyMessage(id) {
  if (!MESSAGE_ID_PATTERN.test(id)) throw new Error("Invalid message id.");
  const res = await fetch(`/api/me/messages/${id}`);
  if (res.status === 200) {
    const message = await res.json();
    // The server must return the message that was asked for, not a different one. The id is
    // covered by the sender's signature, so it can't be changed to match.
    if (message?.id !== id) throw new Error("The server sent a different message.");
    return message;
  }
  if (res.status === 401) throw sessionEnded();
  if (res.status === 404) throw new Error("That message wasn't found.");
  throw new Error(await readError(res, `Could not load the message (HTTP ${res.status}).`));
}

export async function logout() {
  await fetch("/api/logout", { method: "POST" });
}
