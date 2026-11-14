import { afterEach, describe, expect, it, vi } from "vitest";
import { encryptMessage } from "./crypto.js";
import { fetchMessage, saveMessage } from "./api.js";

function mockFetch(status, body) {
  const fn = vi.fn(async () => ({ status, json: async () => body }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe("saveMessage", () => {
  it("sends only the encrypted fields, never the passphrase or plaintext", async () => {
    const passphrase = "correct horse battery staple";
    const plaintext = "meet at noon";
    const encrypted = await encryptMessage(passphrase, plaintext);
    const fetchFn = mockFetch(201, { index: "abc" });

    await expect(saveMessage(encrypted, "")).resolves.toBe("abc");

    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe("/api/messages");
    const sent = JSON.parse(init.body);
    expect(Object.keys(sent).sort()).toEqual(["index", "message"]);
    expect(sent.index).toBeNull();
    expect(Object.keys(sent.message).sort()).toEqual(["ct", "iter", "iv", "kdf", "salt", "v"]);
    expect(init.body).not.toContain(passphrase);
    expect(init.body).not.toContain(plaintext);
  });

  it("drops unexpected fields from the encrypted JSON", async () => {
    const fetchFn = mockFetch(201, { index: "x" });
    const tampered = JSON.stringify({ v: 1, kdf: "k", iter: 1, salt: "s", iv: "i", ct: "c", passphrase: "oops" });
    await saveMessage(tampered, "x");
    expect(fetchFn.mock.calls[0][1].body).not.toContain("oops");
  });

  it("rejects a bad index without calling the server", async () => {
    const fetchFn = mockFetch(201, {});
    await expect(saveMessage("{}", "has space")).rejects.toThrow(/Index must be/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("reports a taken index", async () => {
    mockFetch(409, { detail: "That index is already taken." });
    await expect(saveMessage(JSON.stringify({}), "dup")).rejects.toThrow(/already taken/);
  });
});

describe("fetchMessage", () => {
  it("returns the encrypted message as JSON that decryptMessage accepts", async () => {
    const message = { v: 1, kdf: "PBKDF2-SHA256", iter: 600000, salt: "a", iv: "b", ct: "c" };
    mockFetch(200, { index: "abc", message });
    expect(JSON.parse(await fetchMessage("abc"))).toEqual(message);
  });

  it("reports a missing message", async () => {
    mockFetch(404, { detail: "No message with that index." });
    await expect(fetchMessage("nope")).rejects.toThrow(/No message found/);
  });

  it("rejects a bad index without calling the server", async () => {
    const fetchFn = mockFetch(200, {});
    await expect(fetchMessage("../etc/passwd")).rejects.toThrow(/Index must be/);
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
