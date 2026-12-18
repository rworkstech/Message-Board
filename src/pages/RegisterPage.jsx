import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { MIN_PASSPHRASE_LENGTH, checkPassphrase } from "../crypto.js";
import {
  createKeyFile,
  exportPublicKeys,
  generateKeyPairs,
  normalizeUsername,
  registrationMessage,
  sign,
} from "../keys.js";
import { registerUser } from "../api.js";
import Page from "../components/Page.jsx";

const STEPS = [
  "Pick a username and a key file passphrase of at least 15 characters.",
  "Your browser generates two key pairs: RSA-OAEP-3072 to receive encrypted messages, and ECDSA P-256 to sign the messages you send.",
  "Your private keys are encrypted with your passphrase into a key file, which downloads to your computer.",
  "Only your username and public keys are sent to the server, along with a signature proving you hold the matching private key.",
];

const KEEP_SAFE =
  "Keep your key file and passphrase safe. You need both to log in, and nobody can recover them for you, not even the server.";

function keyFileName(username) {
  return `msgboard-${username}.keys.json`;
}

export default function RegisterPage() {
  const [username, setUsername] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [step, setStep] = useState("");
  const [created, setCreated] = useState(null); // { username, url }

  // Free the download URL when leaving the page.
  useEffect(() => () => created && URL.revokeObjectURL(created.url), [created]);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");

    // Checked up front, before the slow key generation.
    let name;
    try {
      name = normalizeUsername(username);
      checkPassphrase(passphrase);
    } catch (err) {
      return setError(err.message);
    }
    if (passphrase !== confirm) return setError("The passphrases don't match.");

    try {
      setStep("Generating keys…");
      const pairs = await generateKeyPairs();
      const publicKeys = await exportPublicKeys(pairs);

      // Build the encrypted key file before registering, so an account never exists
      // without a key file to go with it.
      setStep("Encrypting the key file…");
      const keyFile = await createKeyFile(name, pairs, passphrase);

      setStep("Creating the user…");
      const proof = await sign(
        pairs.signing.privateKey,
        registrationMessage(name, publicKeys.encPublicKey, publicKeys.signPublicKey)
      );
      await registerUser({ username: name, ...publicKeys, proof });

      // The key file is made into a download right here. It is never sent anywhere.
      const url = URL.createObjectURL(new Blob([keyFile], { type: "application/json" }));
      setCreated({ username: name, url });
      setPassphrase("");
      setConfirm("");
      download(url, keyFileName(name));
    } catch (err) {
      setError(err.message);
    } finally {
      setStep("");
    }
  }

  function download(url, filename) {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
  }

  if (created) {
    return (
      <Page
        eyebrow="Account"
        title="Account created"
        intro="Your keys are ready. Next, log in with your key file."
        steps={[
          <>
            Find <code>{keyFileName(created.username)}</code> in your downloads.
          </>,
          "Move it somewhere safe, such as a password manager or an encrypted drive.",
          "Log in by choosing the key file and entering its passphrase.",
        ]}
        note={KEEP_SAFE}
        noteTone="warning"
      >
        <p className="alert alert-success">
          ✓ Your username is <code>{created.username}</code>. Your key file{" "}
          <code>{keyFileName(created.username)}</code> should be downloading now.
        </p>
        <div className="button-row">
          <Link to="/login" className="btn btn-primary">
            Go to log in
          </Link>
          <button
            type="button"
            className="secondary"
            onClick={() => download(created.url, keyFileName(created.username))}
          >
            Download the key file again
          </button>
        </div>
      </Page>
    );
  }

  return (
    <Page
      eyebrow="Account"
      title="Create an account"
      intro="Your account is a pair of keys made in your browser. No password is stored on the server."
      steps={STEPS}
      note={KEEP_SAFE}
      noteTone="warning"
    >
      <form onSubmit={handleSubmit}>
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
          <small className="hint">
            3–32 characters: letters, numbers, - and _, starting with a letter. Not case-sensitive.
          </small>
        </label>
        <label>
          Key file passphrase
          <input
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
          />
          <small className="hint">
            At least {MIN_PASSPHRASE_LENGTH} characters. It encrypts your private keys in the key
            file and is never sent to the server.
          </small>
        </label>
        <label>
          Confirm passphrase
          <input
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        <button type="submit" disabled={!!step}>
          {step || "Create account"}
        </button>
      </form>
      {error && <p className="alert alert-error">{error}</p>}
      <p className="card-foot">
        Already have a key file? <Link to="/login">Log in</Link>
      </p>
    </Page>
  );
}
