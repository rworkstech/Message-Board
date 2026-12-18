import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { decryptMessage } from "../crypto.js";
import { fetchMessage } from "../api.js";
import Page from "../components/Page.jsx";

const STEPS = [
  "Enter the index the sender shared with you.",
  "The server sends back only the cipher text. It has nothing else to give.",
  "Enter the passphrase to decrypt the message here in your browser.",
];

export default function LookupPage() {
  const { index: indexFromUrl = "" } = useParams();
  const navigate = useNavigate();

  const [index, setIndex] = useState(indexFromUrl);
  const [encrypted, setEncrypted] = useState("");
  const [lookupError, setLookupError] = useState("");
  const [looking, setLooking] = useState(false);

  const [passphrase, setPassphrase] = useState("");
  const [plaintext, setPlaintext] = useState(null);
  const [decryptError, setDecryptError] = useState("");
  const [decrypting, setDecrypting] = useState(false);

  // Fetch whenever the index in the URL changes (e.g. arriving from the Encrypt page).
  useEffect(() => {
    setIndex(indexFromUrl);
    setEncrypted("");
    setPlaintext(null);
    setLookupError("");
    setDecryptError("");
    if (!indexFromUrl) return;

    let cancelled = false;
    setLooking(true);
    fetchMessage(indexFromUrl)
      .then((json) => !cancelled && setEncrypted(json))
      .catch((err) => !cancelled && setLookupError(err.message))
      .finally(() => !cancelled && setLooking(false));
    return () => {
      cancelled = true;
    };
  }, [indexFromUrl]);

  function handleLookup(e) {
    e.preventDefault();
    const trimmed = index.trim();
    if (!trimmed) return setLookupError("Please enter an index.");
    navigate(`/lookup/${encodeURIComponent(trimmed)}`);
  }

  async function handleDecrypt(e) {
    e.preventDefault();
    setDecryptError("");
    setPlaintext(null);
    if (!passphrase) return setDecryptError("Please enter a passphrase.");
    setDecrypting(true);
    try {
      setPlaintext(await decryptMessage(passphrase, encrypted));
    } catch (err) {
      setDecryptError(err.message);
    } finally {
      setDecrypting(false);
    }
  }

  return (
    <Page
      eyebrow="Passphrase messages"
      title="Look up a message"
      intro="Download a saved message by its index, then unlock it with its passphrase."
      steps={STEPS}
      note="Anyone who knows an index can download that cipher text, but it's unreadable without the passphrase. That's why random indexes and long passphrases matter."
    >
      <form onSubmit={handleLookup}>
        <label>
          Index
          <input
            type="text"
            value={index}
            onChange={(e) => setIndex(e.target.value)}
            maxLength={64}
            autoComplete="off"
            spellCheck={false}
          />
        </label>
        <button type="submit" disabled={looking}>
          {looking ? "Looking up…" : "Look up"}
        </button>
      </form>

      {lookupError && <p className="alert alert-error">{lookupError}</p>}

      {encrypted && (
        <div className="result">
          <h3>Encrypted message</h3>
          <textarea rows={10} readOnly value={encrypted} onFocus={(e) => e.target.select()} />

          <form onSubmit={handleDecrypt}>
            <label>
              Passphrase
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                autoComplete="current-password"
              />
            </label>
            <button type="submit" disabled={decrypting}>
              {decrypting ? "Decrypting…" : "Decrypt"}
            </button>
          </form>

          {decryptError && <p className="alert alert-error">{decryptError}</p>}

          {plaintext !== null && (
            <>
              <h3>Plaintext</h3>
              <pre>{plaintext}</pre>
            </>
          )}
        </div>
      )}
    </Page>
  );
}
