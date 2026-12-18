import { useState } from "react";
import { Link } from "react-router-dom";
import { decryptMessage } from "../crypto.js";
import Page from "../components/Page.jsx";

const STEPS = [
  <>
    Paste the encrypted message. It's JSON that starts with <code>{'{"v": 1'}</code>.
  </>,
  "Enter the passphrase the sender gave you.",
  "Your browser rebuilds the key and decrypts. A wrong passphrase and a changed message give the same error, so an attacker learns nothing from it.",
];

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
    <Page
      eyebrow="Passphrase messages"
      title="Decrypt a message"
      intro="Paste an encrypted message you were given and enter its passphrase."
      steps={STEPS}
      note={
        <>
          Were you given an index instead? Use <Link to="/lookup">Look up</Link> to download the
          message first.
        </>
      }
    >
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

      {error && <p className="alert alert-error">{error}</p>}

      {plaintext !== null && (
        <div className="result">
          <h3>Plaintext</h3>
          <pre>{plaintext}</pre>
        </div>
      )}
    </Page>
  );
}
