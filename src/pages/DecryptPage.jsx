import { useState } from "react";
import { decryptMessage } from "../crypto.js";

export default function DecryptPage() {
  const [message, setMessage] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [plaintext, setPlaintext] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setPlaintext(null);
    if (!message.trim()) return setError("Please paste an encrypted message.");
    if (!passphrase) return setError("Please enter a passphrase.");
    setBusy(true);
    try {
      setPlaintext(await decryptMessage(passphrase, message));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <h2>Decrypt a message</h2>
      <form onSubmit={handleSubmit}>
        <label>
          Encrypted message
          <textarea
            rows={10}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder='{ "v": 1, "kdf": "PBKDF2-SHA256", ... }'
          />
        </label>
        <label>
          Passphrase
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? "Decrypting…" : "Decrypt"}
        </button>
      </form>

      {error && <p className="error">{error}</p>}

      {plaintext !== null && (
        <div className="result">
          <h3>Plaintext</h3>
          <pre>{plaintext}</pre>
        </div>
      )}
    </section>
  );
}
