import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { fetchMyMessage, fetchMyMessages, fetchUserKeys } from "../api.js";
import { decryptDirectMessage, importUserKeys, publishedKeysMatchSession } from "../messaging.js";
import { LoginRequired, useAuthErrorHandler, useSession } from "../session.jsx";
import Page from "../components/Page.jsx";

const STEPS = [
  "The list shows who sent each message and when. The server records both.",
  "When you click Open, your browser first checks the sender's signature. If it doesn't match, the message isn't decrypted.",
  "Your private key unwraps the message's one-time AES key, and the message is decrypted here.",
];

function formatTime(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "unknown time" : date.toLocaleString();
}

export default function MessagesPage() {
  const { session } = useSession();
  const handleAuthError = useAuthErrorHandler();

  const [messages, setMessages] = useState(null);
  const [error, setError] = useState("");
  const [ownKeys, setOwnKeys] = useState(null); // { fingerprint, matches }
  const [openId, setOpenId] = useState("");
  const [opened, setOpened] = useState(null); // { id, sender, sentAt, plaintext, fingerprint }
  const [openError, setOpenError] = useState("");
  const [busy, setBusy] = useState(false);
  // Public keys already fetched on this page, by username.
  const keyCache = useRef(new Map());

  const keysFor = useCallback(async (username) => {
    if (!keyCache.current.has(username)) {
      keyCache.current.set(username, await importUserKeys(await fetchUserKeys(username)));
    }
    return keyCache.current.get(username);
  }, []);

  const load = useCallback(async () => {
    setError("");
    try {
      setMessages(await fetchMyMessages());
    } catch (err) {
      if (!handleAuthError(err)) setError(err.message);
    }
  }, [handleAuthError]);

  useEffect(() => {
    if (!session) return;
    load();
    // Check that the keys the server gives out for this user match the key file, so the
    // fingerprint shown below is one the user can trust and share.
    let cancelled = false;
    keysFor(session.username)
      .then(async (keys) => {
        const matches = await publishedKeysMatchSession(session, keys);
        if (!cancelled) setOwnKeys({ fingerprint: keys.fingerprint, matches });
      })
      .catch((err) => {
        if (!cancelled && !handleAuthError(err)) setOwnKeys({ error: err.message });
      });
    return () => {
      cancelled = true;
    };
  }, [session, load, keysFor, handleAuthError]);

  if (!session) return <LoginRequired />;

  async function openMessage(id) {
    setOpenId(id);
    setOpened(null);
    setOpenError("");
    setBusy(true);
    try {
      const message = await fetchMyMessage(id);
      const senderKeys = await keysFor(message.sender);
      // Signature check, unwrap, and decrypt all happen here with the in-memory private key.
      const plaintext = await decryptDirectMessage(session, message, senderKeys);
      setOpened({
        id,
        sender: message.sender,
        sentAt: message.sentAt,
        plaintext,
        fingerprint: senderKeys.fingerprint,
      });
    } catch (err) {
      if (!handleAuthError(err)) setOpenError(err.message);
    } finally {
      setBusy(false);
    }
  }

  // Every id is signed by its sender, so the same id twice means the server is repeating a
  // message.
  const seen = new Set();
  const repeated = new Set();
  for (const m of messages ?? []) (seen.has(m.id) ? repeated : seen).add(m.id);

  return (
    <Page
      eyebrow="Direct messages"
      title="Inbox"
      intro="Messages sent to you. Only your browser can decrypt them."
      steps={STEPS}
      note="Share your key fingerprint with the people who message you, so they can confirm they have your real key."
    >
      <div className="section-head">
        <p className="lead">
          Logged in as <strong>{session.username}</strong>
        </p>
        <Link to="/send" className="btn btn-primary small">
          New message
        </Link>
      </div>

      {ownKeys?.matches === true && (
        <div className="keybox">
          <div className="keybox-label">
            Your key fingerprint
            <span className="badge badge-success">✓ Matches your key file</span>
          </div>
          <code className="fingerprint">{ownKeys.fingerprint}</code>
          <p className="hint">
            Senders see this fingerprint when they write to you, so you can compare it with them.
          </p>
        </div>
      )}
      {ownKeys?.matches === false && (
        <p className="alert alert-error">
          Warning: the public keys the server gives out for you don't match your key file. Messages
          sent to you may be readable by someone else. Don't trust this server.
        </p>
      )}
      {ownKeys?.error && (
        <p className="alert alert-error">Couldn't check your published keys: {ownKeys.error}</p>
      )}

      <div className="section-head sub">
        <h3>Inbox</h3>
        <button type="button" className="secondary small" onClick={load} disabled={busy}>
          Refresh
        </button>
      </div>

      {error && <p className="alert alert-error">{error}</p>}
      {messages === null && !error && <p className="hint">Loading…</p>}
      {messages?.length === 0 && <p className="empty">You don't have any messages yet.</p>}
      {repeated.size > 0 && (
        <p className="alert alert-error">
          The server listed the same message more than once. It may be replaying old messages.
        </p>
      )}

      {messages?.length > 0 && (
        <>
          <p className="hint small">
            The sender and time come from the server. The sender is checked against their
            signature when you open a message.
          </p>
          <ul className="inbox">
            {messages.map((m, i) => (
              <li key={`${m.id}-${i}`} className={m.id === openId ? "selected" : undefined}>
                <span className="inbox-from">
                  <strong>{m.sender}</strong>
                  <span className="hint small">
                    {formatTime(m.sentAt)}
                    {repeated.has(m.id) && <span className="error"> · repeated</span>}
                  </span>
                </span>
                <button
                  type="button"
                  className={m.id === openId ? "small" : "secondary small"}
                  onClick={() => openMessage(m.id)}
                  disabled={busy}
                >
                  {busy && m.id === openId ? "Opening…" : "Open"}
                </button>
              </li>
            ))}
          </ul>
        </>
      )}

      {openError && <p className="alert alert-error">{openError}</p>}
      {opened && (
        <article className="message">
          <div className="message-head">
            <span>
              From <strong>{opened.sender}</strong>
            </span>
            <span className="badge badge-success">✓ Signature verified</span>
          </div>
          {/* Rendered as text, never as HTML, so a message can't inject markup or scripts. */}
          <div className="message-body">{opened.plaintext}</div>
          <div className="message-meta">
            <span>Sent {formatTime(opened.sentAt)} (time recorded by the server)</span>
            <span>Signed with {opened.sender}'s signing key, fingerprint:</span>
            <code className="fingerprint">{opened.fingerprint}</code>
          </div>
        </article>
      )}
    </Page>
  );
}
