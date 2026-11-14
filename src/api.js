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
