import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  MIN_PASSPHRASE_LENGTH,
  createKeyFile,
  exportPublicKeys,
  generateKeyPairs,
  normalizeUsername,
  registrationMessage,
  sign,
} from "../keys.js";
import { registerUser } from "../api.js";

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

    let name;
    try {
      name = normalizeUsername(username);
    } catch (err) {
      return setError(err.message);
    }
    if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
      return setError(`The passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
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
      <section>
        <h2>User created</h2>
        <div className="result">
          <p className="success">
            Your username is <code>{created.username}</code>. Your key file{" "}
            <code>{keyFileName(created.username)}</code> should be downloading now.
          </p>
          <p className="hint">
            Keep the key file and passphrase safe. You need both to log in, and nobody can recover
            them for you: the server only has your public keys.
          </p>
          <button type="button" onClick={() => download(created.url, keyFileName(created.username))}>
            Download the key file again
          </button>
          <p>
            <Link to="/login">Go to the login page</Link>
          </p>
        </div>
      </section>
    );
  }

  return (
    <section>
      <h2>Create a user</h2>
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
          {step || "Create user"}
        </button>
      </form>
      {error && <p className="error">{error}</p>}
    </section>
  );
}
