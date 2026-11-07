import { useState } from "react";
import { encryptMessage } from "../crypto.js";

export default function EncryptPage() {
  const [passphrase, setPassphrase] = useState("");
  const [plaintext, setPlaintext] = useState("");
  const [output, setOutput] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setOutput("");
    setCopied(false);
    if (!passphrase) return setError("Please enter a passphrase.");
    setBusy(true);
    try {
      setOutput(await encryptMessage(passphrase, plaintext));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(output);
      setCopied(true);
    } catch {
      setError("Could not copy to clipboard. Select the text and copy it manually.");
    }
  }

  return (
    <section>
      <h2>Encrypt a message</h2>
      <form onSubmit={handleSubmit}>
        <label>
          Passphrase
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        <label>
          Plaintext
          <textarea rows={6} value={plaintext} onChange={(e) => setPlaintext(e.target.value)} />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? "Encrypting…" : "Encrypt"}
        </button>
      </form>

      {error && <p className="error">{error}</p>}

      {output && (
        <div className="result">
          <h3>Encrypted message</h3>
          <textarea rows={10} readOnly value={output} onFocus={(e) => e.target.select()} />
          <button type="button" onClick={handleCopy}>
            {copied ? "Copied!" : "Copy"}
          </button>
        </div>
      )}
    </section>
  );
}
