import { beforeAll, describe, expect, it } from "vitest";
import { toBase64 } from "./crypto.js";
import {
  ECDSA_PARAMS,
  RSA_PARAMS,
  exportPublicKeys,
  generateKeyPairs,
  makeSession,
  sign,
} from "./keys.js";
import {
  MAX_MESSAGE_BYTES,
  decryptDirectMessage,
  encryptDirectMessage,
  importUserKeys,
  messageSignedBytes,
  newMessageId,
  publishedKeysMatchSession,
} from "./messaging.js";

const encoder = new TextEncoder();

/** A user as the app sees them: a logged-in session (private keys) and their public keys. */
async function makeUser(username) {
  const pairs = await generateKeyPairs();
  const publicKeys = await exportPublicKeys(pairs);
  // The same non-extractable, single-use keys that loadKeyFile produces.
  const [encryptKey, signKey] = await Promise.all([
    crypto.subtle
      .exportKey("pkcs8", pairs.encryption.privateKey)
      .then((k) => crypto.subtle.importKey("pkcs8", k, RSA_PARAMS, false, ["unwrapKey"])),
    crypto.subtle
      .exportKey("pkcs8", pairs.signing.privateKey)
      .then((k) => crypto.subtle.importKey("pkcs8", k, ECDSA_PARAMS, false, ["sign"])),
  ]);
  return {
    username,
    session: makeSession({ username, encryptKey, signKey }),
    keys: await importUserKeys({ username, ...publicKeys }),
    publicKeys,
  };
}

/** What the server returns: the sent fields plus the sender it took from the login. */
function asReceived(encrypted, sender) {
  return { ...encrypted, sender, sentAt: "2026-12-02T12:00:00Z" };
}

function flipFirstByte(b64) {
  const bytes = Buffer.from(b64, "base64");
  bytes[0] ^= 1;
  return bytes.toString("base64");
}

// RSA-3072 generation is slow, so make the users once for the whole file.
let alice, bob, mallory;
beforeAll(async () => {
  [alice, bob, mallory] = await Promise.all(["alice", "bob", "mallory"].map(makeUser));
});

describe("sending and receiving", () => {
  it("round-trips, including Unicode", async () => {
    const text = "Meet at noon ☕ — café, 東京, 🚀";
    const sent = await encryptDirectMessage(alice.session, bob.keys, text);
    const got = await decryptDirectMessage(bob.session, asReceived(sent, "alice"), alice.keys);
    expect(got).toBe(text);
  });

  it("sends exactly the stored fields: no plaintext, no sender, no key material", async () => {
    const text = "the secret plan";
    const sent = await encryptDirectMessage(alice.session, bob.keys, text);
    expect(Object.keys(sent).sort()).toEqual(
      ["ct", "id", "iv", "recipient", "signature", "v", "wrappedKey"].sort()
    );
    expect(sent.v).toBe(1);
    expect(sent.recipient).toBe("bob");
    expect(sent.id).toMatch(/^[0-9a-f]{32}$/);
    expect(Buffer.from(sent.wrappedKey, "base64")).toHaveLength(384);
    expect(Buffer.from(sent.iv, "base64")).toHaveLength(12);
    expect(Buffer.from(sent.signature, "base64")).toHaveLength(64);
    // cipher text = plaintext + 16-byte GCM tag
    expect(Buffer.from(sent.ct, "base64")).toHaveLength(encoder.encode(text).length + 16);
    expect(JSON.stringify(sent)).not.toContain(text);
  });

  it("uses a new AES key, IV, and id for every message", async () => {
    const a = await encryptDirectMessage(alice.session, bob.keys, "same text");
    const b = await encryptDirectMessage(alice.session, bob.keys, "same text");
    expect(a.id).not.toBe(b.id);
    expect(a.iv).not.toBe(b.iv);
    expect(a.wrappedKey).not.toBe(b.wrappedKey);
    expect(a.ct).not.toBe(b.ct);
  });

  it("refuses an empty or oversized message", async () => {
    await expect(encryptDirectMessage(alice.session, bob.keys, "")).rejects.toThrow(/Type a message/);
    await expect(
      encryptDirectMessage(alice.session, bob.keys, "x".repeat(MAX_MESSAGE_BYTES + 1))
    ).rejects.toThrow(/too long/);
    // Multi-byte characters count by their UTF-8 size.
    await expect(
      encryptDirectMessage(alice.session, bob.keys, "é".repeat(MAX_MESSAGE_BYTES / 2 + 1))
    ).rejects.toThrow(/too long/);
  });

  it("can fill the whole size limit", async () => {
    const text = "x".repeat(MAX_MESSAGE_BYTES);
    const sent = await encryptDirectMessage(alice.session, bob.keys, text);
    expect(Buffer.from(sent.ct, "base64")).toHaveLength(64 * 1024);
  });
});

describe("only the recipient can read it", () => {
  let sent;
  beforeAll(async () => {
    sent = await encryptDirectMessage(alice.session, bob.keys, "for bob only");
  });

  it("refuses a message addressed to someone else", async () => {
    await expect(
      decryptDirectMessage(mallory.session, asReceived(sent, "alice"), alice.keys)
    ).rejects.toThrow(/isn't addressed to you/);
  });

  it("can't be unwrapped with any other private key", async () => {
    // Mallory's private key in a session that claims to be bob.
    const fakeBob = makeSession({
      username: "bob",
      encryptKey: mallory.session.encryptKey,
      signKey: mallory.session.signKey,
    });
    await expect(
      decryptDirectMessage(fakeBob, asReceived(sent, "alice"), alice.keys)
    ).rejects.toThrow(/couldn't be unwrapped/);
  });

  it("can't be redirected by changing the recipient", async () => {
    const redirected = { ...asReceived(sent, "alice"), recipient: "mallory" };
    await expect(decryptDirectMessage(mallory.session, redirected, alice.keys)).rejects.toThrow(
      /signature doesn't match/
    );
  });
});

describe("the sender is checked", () => {
  let sent;
  beforeAll(async () => {
    sent = await encryptDirectMessage(alice.session, bob.keys, "from alice");
  });

  it("rejects a message the server says is from someone else", async () => {
    // The server claims mallory sent it, and hands over mallory's keys.
    await expect(
      decryptDirectMessage(bob.session, asReceived(sent, "mallory"), mallory.keys)
    ).rejects.toThrow(/signature doesn't match mallory's/);
  });

  it("rejects the wrong user's keys", async () => {
    await expect(
      decryptDirectMessage(bob.session, asReceived(sent, "alice"), mallory.keys)
    ).rejects.toThrow(/aren't the sender's keys/);
  });

  it("rejects mallory's key served as alice's", async () => {
    const swapped = await importUserKeys({ ...mallory.publicKeys, username: "alice" });
    await expect(
      decryptDirectMessage(bob.session, asReceived(sent, "alice"), swapped)
    ).rejects.toThrow(/signature doesn't match alice's/);
  });

  it("rejects a forged message signed by mallory but labeled as alice's", async () => {
    const forged = await encryptDirectMessage(mallory.session, bob.keys, "send money");
    await expect(
      decryptDirectMessage(bob.session, asReceived(forged, "alice"), alice.keys)
    ).rejects.toThrow(/signature doesn't match/);
  });

  it("rejects alice's cipher text re-signed by mallory as her own", async () => {
    // Mallory copies alice's wrapped key, IV, and cipher text, and signs them as sender
    // "mallory". Her signature is valid, but the cipher text is bound to sender "alice".
    const resigned = { ...sent };
    resigned.signature = await sign(
      mallory.session.signKey,
      messageSignedBytes({ ...resigned, sender: "mallory" })
    );
    await expect(
      decryptDirectMessage(bob.session, asReceived(resigned, "mallory"), mallory.keys)
    ).rejects.toThrow(/changed or relabeled/);
  });
});

describe("tampering is detected", () => {
  let sent;
  beforeAll(async () => {
    sent = await encryptDirectMessage(alice.session, bob.keys, "don't change me");
  });

  it.each(["wrappedKey", "iv", "ct", "signature"])("in %s", async (field) => {
    const changed = { ...asReceived(sent, "alice"), [field]: flipFirstByte(sent[field]) };
    await expect(decryptDirectMessage(bob.session, changed, alice.keys)).rejects.toThrow(
      /signature doesn't match/
    );
  });

  it("in the id", async () => {
    const changed = { ...asReceived(sent, "alice"), id: newMessageId() };
    await expect(decryptDirectMessage(bob.session, changed, alice.keys)).rejects.toThrow(
      /signature doesn't match/
    );
  });

  it.each([
    [{ v: 2 }, /Unsupported message version/],
    [{ id: "not-an-id" }, /Invalid message id/],
    [{ sender: "Alice" }, /invalid sender/],
    [{ iv: "!!!" }, /IV isn't valid Base64/],
    [{ iv: toBase64(new Uint8Array(16)) }, /IV has the wrong length/],
    [{ wrappedKey: toBase64(new Uint8Array(256)) }, /wrapped key has the wrong length/],
    [{ signature: 5 }, /signature isn't valid Base64/],
  ])("rejects malformed fields %j", async (change, pattern) => {
    const changed = { ...asReceived(sent, "alice"), ...change };
    await expect(decryptDirectMessage(bob.session, changed, alice.keys)).rejects.toThrow(pattern);
  });

  it("rejects a validly signed message whose wrapped key is only AES-128", async () => {
    // A sender who doesn't follow the protocol. Built by hand to get past encryptDirectMessage.
    const id = newMessageId();
    const weakKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, true, [
      "encrypt",
    ]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(`msgboard-dm-v1\n${id}\nalice\nbob`) },
      weakKey,
      encoder.encode("weak")
    );
    const wrapped = await crypto.subtle.wrapKey("raw", weakKey, bob.keys.encKey, {
      name: "RSA-OAEP",
    });
    const fields = {
      v: 1,
      id,
      recipient: "bob",
      wrappedKey: toBase64(new Uint8Array(wrapped)),
      iv: toBase64(iv),
      ct: toBase64(new Uint8Array(ct)),
    };
    fields.signature = await sign(
      alice.session.signKey,
      messageSignedBytes({ ...fields, sender: "alice" })
    );
    await expect(
      decryptDirectMessage(bob.session, asReceived(fields, "alice"), alice.keys)
    ).rejects.toThrow(/isn't AES-256/);
  });
});

describe("signed bytes", () => {
  it("match the server's (same test vector as server/tests/test_direct_messages.py)", async () => {
    const wrapped = new Uint8Array(384).map((_, i) => i % 256);
    const fields = {
      id: "00112233445566778899aabbccddeeff",
      sender: "alice",
      recipient: "bob",
      wrappedKey: toBase64(wrapped),
      iv: toBase64(new Uint8Array(12).map((_, i) => i)),
      ct: toBase64(new Uint8Array(16).map((_, i) => i)),
    };
    const digest = Buffer.from(
      await crypto.subtle.digest("SHA-256", messageSignedBytes(fields))
    ).toString("hex");
    expect(digest).toBe("f3d59ea1ca3823a868bb40bc223a2d549a81d75730cb8f1f42ad26d581cdffae");
  });

  it("only take usernames in stored form", () => {
    const fields = { id: newMessageId(), recipient: "bob", wrappedKey: "", iv: "", ct: "" };
    expect(() => messageSignedBytes({ ...fields, sender: "alice\nbob" })).toThrow(/Invalid username/);
    expect(() => messageSignedBytes({ ...fields, sender: "Alice" })).toThrow(/Invalid username/);
  });
});

describe("public keys from the server", () => {
  it("are imported only for wrapping and verifying", () => {
    expect(bob.keys.encKey.usages).toEqual(["wrapKey"]);
    expect(bob.keys.signKey.usages).toEqual(["verify"]);
    expect(Object.isFrozen(bob.keys)).toBe(true);
  });

  it("have a stable fingerprint that differs between users", async () => {
    expect(bob.keys.fingerprint).toMatch(/^([0-9a-f]{4} ){15}[0-9a-f]{4}$/);
    const again = await importUserKeys({ username: "bob", ...bob.publicKeys });
    expect(again.fingerprint).toBe(bob.keys.fingerprint);
    expect(alice.keys.fingerprint).not.toBe(bob.keys.fingerprint);
  });

  it("refuse a weaker RSA key", async () => {
    const weak = await crypto.subtle.generateKey(
      { ...RSA_PARAMS, modulusLength: 2048 },
      true,
      ["wrapKey", "unwrapKey"]
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", weak.publicKey));
    await expect(
      importUserKeys({ ...bob.publicKeys, username: "bob", encPublicKey: toBase64(spki) })
    ).rejects.toThrow(/wrong size/);
  });

  it("refuse swapped keys, bad Base64, and bad usernames", async () => {
    const { encPublicKey, signPublicKey } = bob.publicKeys;
    await expect(
      importUserKeys({ username: "bob", encPublicKey: signPublicKey, signPublicKey: encPublicKey })
    ).rejects.toThrow(/wrong size/);
    await expect(
      importUserKeys({ username: "bob", encPublicKey: "%%%", signPublicKey })
    ).rejects.toThrow(/Base64/);
    await expect(
      importUserKeys({ username: "<b>bob</b>", encPublicKey, signPublicKey })
    ).rejects.toThrow(/invalid username/);
  });
});

describe("publishedKeysMatchSession", () => {
  it("is true for the user's own published keys", async () => {
    expect(await publishedKeysMatchSession(bob.session, bob.keys)).toBe(true);
  });

  it("is false if the server publishes someone else's keys for the user", async () => {
    const swapped = await importUserKeys({ ...mallory.publicKeys, username: "bob" });
    expect(await publishedKeysMatchSession(bob.session, swapped)).toBe(false);
  });

  it("is false if only one of the two keys was swapped", async () => {
    const encSwapped = await importUserKeys({
      username: "bob",
      encPublicKey: mallory.publicKeys.encPublicKey,
      signPublicKey: bob.publicKeys.signPublicKey,
    });
    const signSwapped = await importUserKeys({
      username: "bob",
      encPublicKey: bob.publicKeys.encPublicKey,
      signPublicKey: mallory.publicKeys.signPublicKey,
    });
    expect(await publishedKeysMatchSession(bob.session, encSwapped)).toBe(false);
    expect(await publishedKeysMatchSession(bob.session, signSwapped)).toBe(false);
  });

  it("is false for keys published under another name", async () => {
    expect(await publishedKeysMatchSession(bob.session, alice.keys)).toBe(false);
  });
});
