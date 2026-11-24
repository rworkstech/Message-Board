import { beforeAll, describe, expect, it } from "vitest";
import {
  MIN_PASSPHRASE_LENGTH,
  checkPassphrase,
  decryptMessage,
  encryptMessage,
} from "./crypto.js";

const PASSPHRASE = "test123 is long enough";
const PLAINTEXT = "Hello world";

// Flip one bit in a Base64 field, so the change always affects real bytes.
function tamper(messageJson, field) {
  const msg = JSON.parse(messageJson);
  const bytes = Buffer.from(msg[field], "base64");
  bytes[Math.floor(bytes.length / 2)] ^= 0x01;
  msg[field] = bytes.toString("base64");
  return JSON.stringify(msg);
}

function withFields(messageJson, changes) {
  return JSON.stringify({ ...JSON.parse(messageJson), ...changes });
}

const DECRYPT_FAILED = /wrong passphrase or the message was tampered with/;

describe("encryptMessage output format", () => {
  let message;
  beforeAll(async () => {
    message = await encryptMessage(PASSPHRASE, PLAINTEXT);
  });

  it("is JSON with the expected version and parameters", () => {
    const msg = JSON.parse(message);
    expect(msg).toMatchObject({ v: 1, kdf: "PBKDF2-SHA256", iter: 600000 });
    expect(Object.keys(msg).sort()).toEqual(["ct", "iter", "iv", "kdf", "salt", "v"]);
  });

  it("uses a 16-byte salt and a 12-byte IV", () => {
    const msg = JSON.parse(message);
    expect(Buffer.from(msg.salt, "base64")).toHaveLength(16);
    expect(Buffer.from(msg.iv, "base64")).toHaveLength(12);
  });

  it("produces ciphertext the length of the plaintext plus a 16-byte GCM tag", () => {
    const msg = JSON.parse(message);
    expect(Buffer.from(msg.ct, "base64")).toHaveLength(PLAINTEXT.length + 16);
  });

  it("does not include the plaintext or passphrase in the output", () => {
    expect(message).not.toContain(PLAINTEXT);
    expect(message).not.toContain(PASSPHRASE);
  });
});

describe("passphrase rule", () => {
  const TOO_SHORT = new RegExp(`at least ${MIN_PASSPHRASE_LENGTH}`);

  it.each(["", "a", "fourteen chars", undefined])("refuses to encrypt with %j", async (bad) => {
    await expect(encryptMessage(bad, PLAINTEXT)).rejects.toThrow(TOO_SHORT);
  });

  it("counts characters, not UTF-16 units", () => {
    expect(() => checkPassphrase("🔐".repeat(14))).toThrow(TOO_SHORT);
    expect(() => checkPassphrase("🔐".repeat(15))).not.toThrow();
  });

  it("accepts exactly 15 characters", () => {
    expect(() => checkPassphrase("x".repeat(MIN_PASSPHRASE_LENGTH))).not.toThrow();
  });
});

describe("round trip", () => {
  it("decrypts back to the original plaintext", async () => {
    const message = await encryptMessage(PASSPHRASE, PLAINTEXT);
    expect(await decryptMessage(PASSPHRASE, message)).toBe(PLAINTEXT);
  });

  it("handles Unicode", async () => {
    const text = "héllo 🔐 你好";
    const message = await encryptMessage(PASSPHRASE, text);
    expect(await decryptMessage(PASSPHRASE, message)).toBe(text);
  });

  it("handles an empty plaintext", async () => {
    const message = await encryptMessage(PASSPHRASE, "");
    expect(await decryptMessage(PASSPHRASE, message)).toBe("");
  });
});

describe("fresh randomness per message", () => {
  it("uses a different salt, IV, and ciphertext each time", async () => {
    const a = JSON.parse(await encryptMessage(PASSPHRASE, PLAINTEXT));
    const b = JSON.parse(await encryptMessage(PASSPHRASE, PLAINTEXT));
    expect(a.salt).not.toBe(b.salt);
    expect(a.iv).not.toBe(b.iv);
    expect(a.ct).not.toBe(b.ct);
  });
});

describe("authentication failures", () => {
  let message;
  beforeAll(async () => {
    message = await encryptMessage(PASSPHRASE, PLAINTEXT);
  });

  it("rejects a wrong passphrase", async () => {
    await expect(decryptMessage("test124 is long enough", message)).rejects.toThrow(
      DECRYPT_FAILED
    );
  });

  it("rejects tampered ciphertext", async () => {
    await expect(decryptMessage(PASSPHRASE, tamper(message, "ct"))).rejects.toThrow(DECRYPT_FAILED);
  });

  it("rejects a tampered salt", async () => {
    await expect(decryptMessage(PASSPHRASE, tamper(message, "salt"))).rejects.toThrow(DECRYPT_FAILED);
  });

  it("rejects a tampered IV", async () => {
    await expect(decryptMessage(PASSPHRASE, tamper(message, "iv"))).rejects.toThrow(DECRYPT_FAILED);
  });
});

describe("malformed input", () => {
  let message;
  beforeAll(async () => {
    message = await encryptMessage(PASSPHRASE, PLAINTEXT);
  });

  it("rejects input that is not JSON", async () => {
    await expect(decryptMessage(PASSPHRASE, "hello")).rejects.toThrow(/not valid JSON/);
  });

  it("rejects an unknown version", async () => {
    await expect(decryptMessage(PASSPHRASE, withFields(message, { v: 2 }))).rejects.toThrow(
      /Unsupported message version/
    );
  });

  it("rejects an unknown KDF", async () => {
    await expect(
      decryptMessage(PASSPHRASE, withFields(message, { kdf: "PBKDF2-SHA1" }))
    ).rejects.toThrow(/Unsupported KDF/);
  });

  // 1 and 99,999 are below the floor the server and database also enforce.
  it.each([999999999, 2_000_001, 99_999, 1, 0, -1, 1.5, "600000"])("rejects iteration count %j", async (iter) => {
    await expect(decryptMessage(PASSPHRASE, withFields(message, { iter }))).rejects.toThrow(
      /Invalid iteration count/
    );
  });

  it("rejects a missing field", async () => {
    await expect(decryptMessage(PASSPHRASE, withFields(message, { ct: undefined }))).rejects.toThrow(
      /missing salt, iv, or ct/
    );
  });

  it("rejects invalid Base64", async () => {
    await expect(decryptMessage(PASSPHRASE, withFields(message, { iv: "!!!not base64!!!" }))).rejects.toThrow(
      /invalid Base64/
    );
  });

  it("rejects a salt of the wrong length", async () => {
    const shortSalt = Buffer.alloc(4).toString("base64");
    await expect(decryptMessage(PASSPHRASE, withFields(message, { salt: shortSalt }))).rejects.toThrow(
      /Invalid salt length/
    );
  });

  it("rejects an IV of the wrong length", async () => {
    const shortIv = Buffer.alloc(8).toString("base64");
    await expect(decryptMessage(PASSPHRASE, withFields(message, { iv: shortIv }))).rejects.toThrow(
      /Invalid IV length/
    );
  });
});
