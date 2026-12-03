import { beforeAll, describe, expect, it } from "vitest";
import {
  ECDSA_PARAMS,
  createKeyFile,
  exportPublicKeys,
  generateKeyPairs,
  RSA_PARAMS,
  loadKeyFile,
  loginMessage,
  makeSession,
  normalizeUsername,
  readKeyFileHeader,
  registrationMessage,
  sign,
} from "./keys.js";

const PASSPHRASE = "correct horse battery staple";

// RSA-3072 generation is slow, so make one set of keys for the whole file.
let pairs, publicKeys, keyFile;
beforeAll(async () => {
  pairs = await generateKeyPairs();
  publicKeys = await exportPublicKeys(pairs);
  keyFile = await createKeyFile("alice", pairs, PASSPHRASE);
});

async function verify(publicKey, signatureB64, bytes) {
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    Buffer.from(signatureB64, "base64"),
    bytes
  );
}

function editFile(changes) {
  return JSON.stringify({ ...JSON.parse(keyFile), ...changes });
}

describe("normalizeUsername", () => {
  it("lowercases, so Alice and alice are the same user", () => {
    expect(normalizeUsername("Alice")).toBe("alice");
    expect(normalizeUsername("  ALICE_1-x ")).toBe("alice_1-x");
  });

  it.each(["ab", "a".repeat(33), "1abc", "al ice", "al.ice", "ålice", "Kate", "a\nb"])(
    "rejects %j",
    (bad) => {
      expect(() => normalizeUsername(bad)).toThrow(/3–32 characters/);
    }
  );
});

describe("generated keys", () => {
  it("are RSA-OAEP 3072 with SHA-256 and ECDSA P-256", () => {
    const enc = pairs.encryption.publicKey.algorithm;
    expect(enc.name).toBe("RSA-OAEP");
    expect(enc.modulusLength).toBe(3072);
    expect(enc.hash.name).toBe("SHA-256");
    expect([...enc.publicExponent]).toEqual([1, 0, 1]);
    expect(pairs.signing.publicKey.algorithm).toEqual({ name: "ECDSA", namedCurve: "P-256" });
  });

  it("export as SPKI of the sizes the server expects", () => {
    expect(Buffer.from(publicKeys.encPublicKey, "base64")).toHaveLength(422);
    expect(Buffer.from(publicKeys.signPublicKey, "base64")).toHaveLength(91);
  });

  it("are new each time", async () => {
    const other = await exportPublicKeys({
      encryption: pairs.encryption,
      signing: await crypto.subtle.generateKey(ECDSA_PARAMS, true, ["sign", "verify"]),
    });
    expect(other.signPublicKey).not.toBe(publicKeys.signPublicKey);
  });
});

describe("key file", () => {
  it("has a readable header and encrypted contents", () => {
    const file = JSON.parse(keyFile);
    expect(Object.keys(file).sort()).toEqual(
      ["ct", "iter", "iv", "kdf", "salt", "type", "username", "v"].sort()
    );
    expect(file).toMatchObject({
      type: "msgboard-keys",
      v: 1,
      username: "alice",
      kdf: "PBKDF2-SHA256",
      iter: 600000,
    });
    expect(readKeyFileHeader(keyFile).username).toBe("alice");
  });

  it("does not contain the passphrase or any private key in the clear", async () => {
    const pkcs8 = Buffer.from(
      await crypto.subtle.exportKey("pkcs8", pairs.signing.privateKey)
    ).toString("base64");
    expect(keyFile).not.toContain(PASSPHRASE);
    expect(keyFile).not.toContain(pkcs8.slice(40, 80));
  });

  it("refuses a short passphrase", async () => {
    await expect(createKeyFile("alice", pairs, "too short")).rejects.toThrow(/at least 15/);
  });

  it("loads back as non-extractable keys that work", async () => {
    const keys = await loadKeyFile(keyFile, PASSPHRASE);
    expect(keys.username).toBe("alice");
    expect(keys.signKey.extractable).toBe(false);
    expect(keys.encryptKey.extractable).toBe(false);
    expect(keys.signKey.usages).toEqual(["sign"]);
    expect(keys.encryptKey.usages).toEqual(["unwrapKey"]);
    await expect(crypto.subtle.exportKey("pkcs8", keys.signKey)).rejects.toThrow();

    // The loaded signing key matches the registered public key.
    const msg = loginMessage("alice", "Y2hhbGxlbmdl");
    expect(await verify(pairs.signing.publicKey, await sign(keys.signKey, msg), msg)).toBe(true);

    // The loaded encryption key unwraps what the public key wrapped.
    const aes = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
    const wrapped = await crypto.subtle.wrapKey("raw", aes, pairs.encryption.publicKey, {
      name: "RSA-OAEP",
    });
    const unwrapped = await crypto.subtle.unwrapKey(
      "raw",
      wrapped,
      keys.encryptKey,
      { name: "RSA-OAEP" },
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    expect(unwrapped.algorithm).toEqual({ name: "AES-GCM", length: 256 });
  });

  it("loads an RSA key that can't decrypt data directly, only unwrap keys", async () => {
    const keys = await loadKeyFile(keyFile, PASSPHRASE);
    await expect(
      crypto.subtle.decrypt({ name: "RSA-OAEP" }, keys.encryptKey, new Uint8Array(384))
    ).rejects.toThrow();
  });

  it("rejects the wrong passphrase", async () => {
    await expect(loadKeyFile(keyFile, "wrong passphrase!!")).rejects.toThrow(
      /wrong passphrase or the key file was tampered with/
    );
  });

  it("rejects a changed username, because the header is bound to the cipher text", async () => {
    await expect(loadKeyFile(editFile({ username: "bob" }), PASSPHRASE)).rejects.toThrow(
      /tampered/
    );
  });

  it("rejects files that aren't key files", () => {
    expect(() => readKeyFileHeader("not json")).toThrow(/valid JSON/);
    expect(() => readKeyFileHeader(editFile({ type: "other" }))).toThrow(/isn't a Message Board/);
    expect(() => readKeyFileHeader(editFile({ v: 2 }))).toThrow(/version/);
  });

  it.each(["Alice", "alice\n", "a", "<img src=x>", "alice\nmsgboard-register-v1"])(
    "rejects a header username of %j",
    (username) => {
      expect(() => readKeyFileHeader(editFile({ username }))).toThrow(/username isn't valid/);
    }
  );

  it("won't create a key file for a username that isn't in stored form", async () => {
    await expect(createKeyFile("Alice", pairs, PASSPHRASE)).rejects.toThrow(/Invalid username/);
  });
});

describe("session", () => {
  let loaded;
  beforeAll(async () => {
    loaded = await loadKeyFile(keyFile, PASSPHRASE);
  });

  it("loadKeyFile returns a frozen session", () => {
    expect(Object.isFrozen(loaded)).toBe(true);
    expect(() => {
      "use strict";
      loaded.username = "bob";
    }).toThrow(TypeError);
    expect(loaded.username).toBe("alice");
  });

  it("can be rebuilt from valid keys", () => {
    expect(makeSession({ ...loaded })).toEqual(loaded);
  });

  it("refuses extractable keys", () => {
    // The freshly generated pairs are extractable, so they could be copied out by script.
    expect(() =>
      makeSession({
        username: "alice",
        encryptKey: pairs.encryption.privateKey,
        signKey: loaded.signKey,
      })
    ).toThrow(/non-extractable RSA-OAEP/);
    expect(() =>
      makeSession({ username: "alice", encryptKey: loaded.encryptKey, signKey: pairs.signing.privateKey })
    ).toThrow(/non-extractable ECDSA/);
  });

  it("refuses public keys and swapped keys", () => {
    expect(() =>
      makeSession({ username: "alice", encryptKey: pairs.encryption.publicKey, signKey: loaded.signKey })
    ).toThrow();
    expect(() =>
      makeSession({ username: "alice", encryptKey: loaded.signKey, signKey: loaded.encryptKey })
    ).toThrow();
  });

  it("refuses a key that can do more than its one job", async () => {
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", pairs.encryption.privateKey);
    const extraUsage = await crypto.subtle.importKey("pkcs8", pkcs8, RSA_PARAMS, false, [
      "decrypt",
      "unwrapKey",
    ]);
    expect(() => makeSession({ ...loaded, encryptKey: extraUsage })).toThrow(/RSA-OAEP/);
    const decryptOnly = await crypto.subtle.importKey("pkcs8", pkcs8, RSA_PARAMS, false, ["decrypt"]);
    expect(() => makeSession({ ...loaded, encryptKey: decryptOnly })).toThrow(/RSA-OAEP/);
  });

  it("refuses things that aren't keys", () => {
    expect(() => makeSession({ ...loaded, signKey: "not a key" })).toThrow(/ECDSA/);
    expect(() => makeSession({ ...loaded, encryptKey: { type: "private", extractable: false } })).toThrow(
      /RSA-OAEP/
    );
  });

  it.each(["Alice", "", "alice\n", 42])("refuses username %j", (username) => {
    expect(() => makeSession({ ...loaded, username })).toThrow(/Invalid username/);
  });
});

describe("signatures", () => {
  it("are the raw 64-byte form", async () => {
    const sig = await sign(pairs.signing.privateKey, loginMessage("alice", "abc"));
    expect(Buffer.from(sig, "base64")).toHaveLength(64);
  });

  it("sign the labelled message, not just the challenge", () => {
    const text = new TextDecoder().decode(loginMessage("alice", "Q0hBTA=="));
    expect(text).toBe("msgboard-login-v1\nalice\nQ0hBTA==");
  });

  it("only sign a username in stored form", () => {
    expect(() => loginMessage("Alice", "x")).toThrow(/Invalid username/);
    expect(() => loginMessage("alice\nmsgboard-register-v1", "x")).toThrow(/Invalid username/);
    expect(() => registrationMessage("alice\n", "a", "b")).toThrow(/Invalid username/);
  });

  it("can't be reused between registration and login", async () => {
    const reg = registrationMessage("alice", publicKeys.encPublicKey, publicKeys.signPublicKey);
    const sig = await sign(pairs.signing.privateKey, reg);
    expect(await verify(pairs.signing.publicKey, sig, reg)).toBe(true);
    expect(await verify(pairs.signing.publicKey, sig, loginMessage("alice", "x"))).toBe(false);
  });
});
