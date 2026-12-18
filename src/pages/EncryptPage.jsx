import { useState } from "react";
import { Link } from "react-router-dom";
import { MIN_PASSPHRASE_LENGTH, encryptMessage } from "../crypto.js";
import { saveMessage } from "../api.js";
import Page from "../components/Page.jsx";

const STEPS = [
  "Your browser turns the passphrase into an AES-256 key with PBKDF2-SHA256 (600,000 rounds) and a fresh random salt.",
  "The message is encrypted with AES-256-GCM and a random IV. Any change to the result makes decryption fail.",
  "Copy the result, or save it to the board and share its index.",
];

export default function EncryptPage() {
  const [passphrase, setPassphrase] = useState("");
  const [plaintext, setPlaintext] = useState("");
  const [output, setOutput] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [index, setIndex] = useState("");
  const [saving, setSaving] = useState(false);
  const [savedIndex, setSavedIndex] = useState("");

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setOutput("");
    setCopied(false);
    setSavedIndex("");
    setBusy(true);
    try {
      // Throws straight away for a passphrase under MIN_PASSPHRASE_LENGTH (crypto.js).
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

  async function handleSave() {
    setError("");
    setSaving(true);
    try {
      // Only the encrypted output is sent. The passphrase and plaintext stay here.
      setSavedIndex(await saveMessage(output, index));
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Page
      eyebrow="Passphrase messages"
      title="Encrypt a message"
      intro="Lock a message with a passphrase. Anyone you give the passphrase to can read it, and no account is needed."
      steps={STEPS}
      note="Send the passphrase over a different channel than the index, for example the index by email and the passphrase by text. The server never sees the passphrase or your text."
    >
      <form onSubmit={handleSubmit}>
        <label>
          Passphrase
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
          />
          <small className="hint">
            At least {MIN_PASSPHRASE_LENGTH} characters. Anyone who finds a saved message can try
            to guess its passphrase offline, so a few random words work well.
          </small>
        </label>
        <label>
          Plaintext
          <textarea rows={6} value={plaintext} onChange={(e) => setPlaintext(e.target.value)} />
        </label>
        <button type="submit" disabled={busy}>
          {busy ? "Encrypting…" : "Encrypt"}
        </button>
      </form>

      {error && <p className="alert alert-error">{error}</p>}

      {output && (
        <div className="result">
          <h3>Encrypted message</h3>
          <textarea rows={10} readOnly value={output} onFocus={(e) => e.target.select()} />
          <button type="button" className="secondary" onClick={handleCopy}>
            {copied ? "Copied!" : "Copy"}
          </button>

          <hr className="divider" />
          <h3>Save to the message board</h3>
          {savedIndex ? (
            <p className="alert alert-success">
              ✓ Saved with index <code>{savedIndex}</code>.{" "}
              <Link to={`/lookup/${encodeURIComponent(savedIndex)}`}>Look it up</Link>
            </p>
          ) : (
            <>
              <label>
                Index (optional)
                <input
                  type="text"
                  value={index}
                  onChange={(e) => setIndex(e.target.value)}
                  maxLength={64}
                  pattern="[A-Za-z0-9_\-]{1,64}"
                  placeholder="Leave blank for a random index"
                  autoComplete="off"
                  spellCheck={false}
                />
                <small className="hint">
                  Letters, numbers, - and _ only, up to 64 characters. Anyone who knows or guesses
                  the index can download the cipher text, but they still need the passphrase to read
                  it. A random index is much harder to guess.
                </small>
              </label>
              <button type="button" onClick={handleSave} disabled={saving}>
                {saving ? "Saving…" : "Save"}
              </button>
            </>
          )}
        </div>
      )}
    </Page>
  );
}
