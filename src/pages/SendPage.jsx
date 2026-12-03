import { useState } from "react";
import { fetchUserKeys, sendDirectMessage } from "../api.js";
import { normalizeUsername } from "../keys.js";
import { MAX_MESSAGE_BYTES, encryptDirectMessage, importUserKeys } from "../messaging.js";
import { LoginRequired, useAuthErrorHandler, useSession } from "../session.jsx";

export default function SendPage() {
  const { session } = useSession();
  const handleAuthError = useAuthErrorHandler();

  const [recipientInput, setRecipientInput] = useState("");
  const [recipient, setRecipient] = useState(null); // frozen { username, encKey, signKey, fingerprint }
  const [plaintext, setPlaintext] = useState("");
  const [error, setError] = useState("");
  const [step, setStep] = useState("");
  const [sentTo, setSentTo] = useState("");

  if (!session) return <LoginRequired />;

  function fail(err) {
    if (!handleAuthError(err)) setError(err.message);
  }

  async function handleLookup(e) {
    e.preventDefault();
    setError("");
    setSentTo("");
    setRecipient(null);
    let name;
    try {
      name = normalizeUsername(recipientInput);
    } catch (err) {
      return setError(err.message);
    }
    setStep("Looking up…");
    try {
      // Fetched fresh from the server every time, and checked to be RSA-3072 and P-256.
      setRecipient(await importUserKeys(await fetchUserKeys(name)));
    } catch (err) {
      fail(err);
    } finally {
      setStep("");
    }
  }

  async function handleSend(e) {
    e.preventDefault();
    setError("");
    setSentTo("");
    setStep("Encrypting and signing…");
    try {
      // Encrypted and signed here. Only cipher text, the wrapped key, and the signature leave
      // the browser.
      const encrypted = await encryptDirectMessage(session, recipient, plaintext);
      setStep("Sending…");
      await sendDirectMessage(encrypted);
      setSentTo(recipient.username);
      setPlaintext("");
    } catch (err) {
      fail(err);
    } finally {
      setStep("");
    }
  }

  return (
    <section>
      <h2>Send a message</h2>
      <p className="lead">
        Sending as <strong>{session.username}</strong>. The message is encrypted in your browser
        so only the recipient can read it, and signed so they can tell it's from you.
      </p>

      <form onSubmit={handleLookup}>
        <div className="field">
          <label htmlFor="recipient">Recipient's username</label>
          <div className="inline-field">
            <input
              id="recipient"
              type="text"
              value={recipientInput}
              onChange={(e) => {
                setRecipientInput(e.target.value);
                setRecipient(null);
                setSentTo("");
              }}
              maxLength={32}
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" disabled={!!step || !recipientInput.trim()}>
              {step === "Looking up…" ? step : "Find user"}
            </button>
          </div>
        </div>
      </form>

      {recipient && (
        <form onSubmit={handleSend} className="compose">
          <div className="keybox">
            <div className="keybox-label">{recipient.username}'s key fingerprint</div>
            <code className="fingerprint">{recipient.fingerprint}</code>
            <p className="hint">
              The server supplies this key. To be sure it's really {recipient.username}'s, compare
              this fingerprint with the one they see on their inbox page, in person or over another
              channel.
            </p>
          </div>
          <label>
            Message
            <textarea
              rows={6}
              value={plaintext}
              onChange={(e) => setPlaintext(e.target.value)}
              maxLength={MAX_MESSAGE_BYTES}
              placeholder={`Write to ${recipient.username}…`}
            />
          </label>
          <button type="submit" disabled={!!step || !plaintext}>
            {step && step !== "Looking up…" ? step : "Encrypt and send"}
          </button>
        </form>
      )}

      {sentTo && (
        <p className="alert alert-success">
          ✓ Encrypted, signed, and sent to <strong>{sentTo}</strong>.
        </p>
      )}
      {error && <p className="alert alert-error">{error}</p>}
    </section>
  );
}
