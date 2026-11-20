import { beforeAll, describe, expect, it } from "vitest";
import {
  ECDSA_PARAMS,
  createKeyFile,
  exportPublicKeys,
  generateKeyPairs,
  loadKeyFile,
  loginMessage,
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
    expect(keys.encryptKey.usages).toEqual(["decrypt"]);
    await expect(crypto.subtle.exportKey("pkcs8", keys.signKey)).rejects.toThrow();

    // The loaded signing key matches the registered public key.
    const msg = loginMessage("alice", "Y2hhbGxlbmdl");
    expect(await verify(pairs.signing.publicKey, await sign(keys.signKey, msg), msg)).toBe(true);

    // The loaded encryption key decrypts what the public key encrypted.
    const ct = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      pairs.encryption.publicKey,
      new TextEncoder().encode("hi")
    );
    const pt = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, keys.encryptKey, ct);
    expect(new TextDecoder().decode(pt)).toBe("hi");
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

  it("can't be reused between registration and login", async () => {
    const reg = registrationMessage("alice", publicKeys.encPublicKey, publicKeys.signPublicKey);
    const sig = await sign(pairs.signing.privateKey, reg);
    expect(await verify(pairs.signing.publicKey, sig, reg)).toBe(true);
    expect(await verify(pairs.signing.publicKey, sig, loginMessage("alice", "x"))).toBe(false);
  });
});
