import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { loadKeyFile, loginMessage, normalizeUsername, readKeyFileHeader, sign } from "../keys.js";
import { requestChallenge, verifyLogin } from "../api.js";
import { useSession } from "../session.jsx";
import Page from "../components/Page.jsx";

const STEPS = [
  "Choose your key file. Your username fills in automatically.",
  "Enter the key file passphrase. The file is decrypted in your browser and never uploaded.",
  "Your browser signs a one-time challenge from the server with your private key, which proves it's you without sending any secret.",
];

const MAX_KEY_FILE_BYTES = 20_000; // a real key file is about 4 KB

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login } = useSession();

  const [username, setUsername] = useState("");
  const [fileText, setFileText] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState("");
  const [step, setStep] = useState("");

  async function handleFile(e) {
    setError("");
    setFileText("");
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_KEY_FILE_BYTES) return setError("That file is too big to be a key file.");
    try {
      const text = await file.text();
      const header = readKeyFileHeader(text);
      setFileText(text);
      if (!username) setUsername(header.username);
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");

    let name;
    try {
      name = normalizeUsername(username);
    } catch (err) {
      return setError(err.message);
    }
    if (!fileText) return setError("Please choose your key file.");
    if (!passphrase) return setError("Please enter the key file passphrase.");

    try {
      if (readKeyFileHeader(fileText).username !== name) {
        throw new Error("That key file belongs to a different username.");
      }

      // Decrypt the key file here in the browser. The keys come back non-extractable.
      setStep("Unlocking the key file…");
      const keys = await loadKeyFile(fileText, passphrase);

      setStep("Logging in…");
      const challenge = await requestChallenge(name);
      const signature = await sign(keys.signKey, loginMessage(name, challenge));
      // Only the username, the challenge, and the signature are sent.
      await verifyLogin(name, challenge, signature);

      login(keys);
      setPassphrase("");
      navigate("/messages");
    } catch (err) {
      setError(err.message);
    } finally {
      setStep("");
    }
  }

  return (
    <Page
      eyebrow="Account"
      title="Log in"
      intro="Unlock your key file to read and send private messages."
      steps={STEPS}
      note="Your private keys stay in this page's memory only. Reloading or closing the tab logs you out, so keep your key file handy."
    >
      {location.state?.notice && (
        <p className="alert alert-info form-top">{location.state.notice}</p>
      )}
      <form onSubmit={handleSubmit}>
        <label>
          Key file
          <input type="file" accept=".json,application/json" onChange={handleFile} />
          <small className="hint">
            The file is read and decrypted in your browser. It is never uploaded.
          </small>
        </label>
        <label>
          Username
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            maxLength={32}
            autoComplete="username"
            spellCheck={false}
          />
        </label>
        <label>
          Key file passphrase
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        <button type="submit" disabled={!!step}>
          {step || "Log in"}
        </button>
      </form>
      {error && <p className="alert alert-error">{error}</p>}
      <p className="card-foot">
        No account yet? <Link to="/register">Create one</Link>
      </p>
    </Page>
  );
}
