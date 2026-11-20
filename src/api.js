// Talks to the FastAPI server. Only the encrypted message (version, KDF, iteration count,
// salt, IV, and cipher text) is ever sent. The passphrase and plaintext stay in the browser.

export const INDEX_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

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
  if (trimmed && !INDEX_PATTERN.test(trimmed)) {
    throw new Error("Index must be 1–64 characters: letters, numbers, - or _.");
  }

  const res = await fetch("/api/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ index: trimmed || null, message }),
  });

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
  if (!INDEX_PATTERN.test(trimmed)) {
    throw new Error("Index must be 1–64 characters: letters, numbers, - or _.");
  }

  const res = await fetch(`/api/messages/${encodeURIComponent(trimmed)}`);
  if (res.status === 200) {
    const { message } = await res.json();
    return JSON.stringify(message, null, 2);
  }
  if (res.status === 404) throw new Error("No message found with that index.");
  throw new Error(await readError(res, `Could not look up the message (HTTP ${res.status}).`));
}

// ---- Users and login (see user-keys-writeup.md) ----

async function postJson(url, body) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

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

export async function fetchMyMessages() {
  const res = await fetch("/api/me/messages");
  if (res.status === 200) return (await res.json()).messages;
  if (res.status === 401) {
    const err = new Error("Your session has ended. Please log in again.");
    err.status = 401;
    throw err;
  }
  throw new Error(await readError(res, `Could not load your messages (HTTP ${res.status}).`));
}

export async function logout() {
  await fetch("/api/logout", { method: "POST" });
}
