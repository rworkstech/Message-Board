import { Link } from "react-router-dom";
import { BrowserIcon, KeyIcon, LockIcon, MailIcon, ServerIcon, ShieldIcon } from "../components/Icons.jsx";
import { useSession } from "../session.jsx";

const ALGORITHMS = ["AES-256-GCM", "RSA-OAEP-3072", "ECDSA P-256", "PBKDF2 · 600k rounds"];

const FAQ = [
  {
    q: "Which one should I use?",
    a: "Use a passphrase message for a quick one-off note to anyone: no account needed, but you have to get the passphrase to them somehow. Use direct messages to talk with people who have an account: nothing to share in advance, and every message is signed so the reader knows it came from you.",
  },
  {
    q: "Why do I have to log in again after reloading the page?",
    a: "Your private keys are only kept in this page's memory, never saved to the browser's storage. That way a script that sneaks onto the page can't copy them, and they're gone when you close the tab. The trade-off is that a reload clears them, so you load your key file again.",
  },
  {
    q: "I lost my key file or forgot its passphrase. Can you reset it?",
    a: "No. The server only has your public keys, so nobody can recover your private keys. Create a new account, and keep the new key file somewhere safe, such as a password manager.",
  },
  {
    q: "What is a key fingerprint and why should I compare it?",
    a: "It's a short code made from someone's public keys. The server hands out public keys, so a dishonest server could swap in its own. If the fingerprint you see on the Send page matches the one your contact sees in their inbox, you know you have their real key.",
  },
  {
    q: "What can the server see?",
    a: "Cipher text, public keys, signatures, and for direct messages who sent a message to whom and when. It never sees a passphrase, a private key, or the text of any message.",
  },
];

export default function HomePage() {
  const { session } = useSession();

  return (
    <div className="home">
      <section className="hero">
        <div className="hero-copy">
          <p className="eyebrow">
            <ShieldIcon size={16} /> Zero-knowledge message board
          </p>
          <h1>Private messages the server can't read.</h1>
          <p className="hero-lead">
            Every message is encrypted and signed right here in your browser before it's sent. The
            server only ever stores cipher text, so even someone who breaks into it learns nothing
            about what you wrote.
          </p>
          <div className="hero-actions">
            {session ? (
              <>
                <Link to="/messages" className="btn btn-primary">
                  Open your inbox
                </Link>
                <Link to="/send" className="btn btn-ghost">
                  Send a message
                </Link>
              </>
            ) : (
              <>
                <Link to="/register" className="btn btn-primary">
                  Create an account
                </Link>
                <Link to="/encrypt" className="btn btn-ghost">
                  Try a passphrase message
                </Link>
              </>
            )}
          </div>
          <ul className="algo-list" aria-label="Algorithms used">
            {ALGORITHMS.map((a) => (
              <li key={a}>{a}</li>
            ))}
          </ul>
        </div>

        <div className="hero-visual" aria-hidden="true">
          <div className="flow-node">
            <BrowserIcon size={22} />
            <span>Your browser</span>
            <small>encrypts &amp; signs</small>
          </div>
          <div className="flow-line">
            <span className="flow-packet">
              <LockIcon size={14} />
            </span>
          </div>
          <div className="flow-node">
            <ServerIcon size={22} />
            <span>Server</span>
            <small>stores cipher text</small>
          </div>
          <div className="flow-line">
            <span className="flow-packet delay">
              <LockIcon size={14} />
            </span>
          </div>
          <div className="flow-node">
            <BrowserIcon size={22} />
            <span>Their browser</span>
            <small>verifies &amp; decrypts</small>
          </div>
        </div>
      </section>

      <section className="section" aria-labelledby="ways-heading">
        <h2 id="ways-heading" className="section-title">
          Two ways to send a message
        </h2>
        <div className="mode-grid">
          <article className="mode-card">
            <div className="mode-icon">
              <KeyIcon />
            </div>
            <h3>Passphrase messages</h3>
            <p className="muted">No account needed. Anyone with the passphrase can read it.</p>
            <ol className="steps">
              <li>
                <strong>Encrypt</strong> your text with a passphrase of at least 15 characters.
              </li>
              <li>
                <strong>Save</strong> it to the board. You get an index, which is the message's
                address.
              </li>
              <li>
                <strong>Share</strong> the index and the passphrase, ideally over different
                channels.
              </li>
              <li>
                The reader uses <strong>Look up</strong> with the index, then the passphrase.
              </li>
            </ol>
            <div className="mode-actions">
              <Link to="/encrypt" className="btn btn-primary small">
                Encrypt a message
              </Link>
              <Link to="/lookup" className="btn btn-ghost small">
                Look one up
              </Link>
            </div>
          </article>

          <article className="mode-card">
            <div className="mode-icon">
              <MailIcon />
            </div>
            <h3>Direct messages</h3>
            <p className="muted">
              Private, signed messages between accounts. Nothing to share in advance.
            </p>
            <ol className="steps">
              <li>
                <strong>Create an account.</strong> Your browser makes your keys and downloads an
                encrypted key file. Keep it safe.
              </li>
              <li>
                <strong>Log in</strong> with your key file and its passphrase.
              </li>
              <li>
                <strong>Send</strong>: find a user, check their key fingerprint, and write your
                message.
              </li>
              <li>
                They <strong>open</strong> it from their inbox, where the signature is checked and
                the message is decrypted.
              </li>
            </ol>
            <div className="mode-actions">
              {session ? (
                <Link to="/send" className="btn btn-primary small">
                  Send a message
                </Link>
              ) : (
                <>
                  <Link to="/register" className="btn btn-primary small">
                    Create an account
                  </Link>
                  <Link to="/login" className="btn btn-ghost small">
                    Log in
                  </Link>
                </>
              )}
            </div>
          </article>
        </div>
      </section>

      <section className="section" aria-labelledby="where-heading">
        <h2 id="where-heading" className="section-title">
          What stays where
        </h2>
        <div className="split">
          <div className="split-card split-safe">
            <h3>
              <BrowserIcon size={18} /> Stays in your browser
            </h3>
            <ul>
              <li>Your passphrases</li>
              <li>The text of every message</li>
              <li>Your private keys (kept in memory and never saved)</li>
              <li>Your key file (decrypted here and never uploaded)</li>
            </ul>
          </div>
          <div className="split-card">
            <h3>
              <ServerIcon size={18} /> Sent to the server
            </h3>
            <ul>
              <li>Encrypted cipher text</li>
              <li>Your public keys and username</li>
              <li>Signatures, so anyone can check who sent a message</li>
              <li>Who messaged whom, and when</li>
            </ul>
          </div>
        </div>
      </section>

      <section className="section" aria-labelledby="faq-heading">
        <h2 id="faq-heading" className="section-title">
          Questions
        </h2>
        <div className="faq">
          {FAQ.map(({ q, a }) => (
            <details key={q}>
              <summary>{q}</summary>
              <p>{a}</p>
            </details>
          ))}
        </div>
      </section>
    </div>
  );
}
