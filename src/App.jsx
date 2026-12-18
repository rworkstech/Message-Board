import { Link, NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import HomePage from "./pages/HomePage.jsx";
import EncryptPage from "./pages/EncryptPage.jsx";
import DecryptPage from "./pages/DecryptPage.jsx";
import LookupPage from "./pages/LookupPage.jsx";
import RegisterPage from "./pages/RegisterPage.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import MessagesPage from "./pages/MessagesPage.jsx";
import SendPage from "./pages/SendPage.jsx";
import { LockIcon, LogOutIcon } from "./components/Icons.jsx";
import { useSession } from "./session.jsx";

export default function App() {
  const { session, logout } = useSession();
  const navigate = useNavigate();

  async function handleLogout() {
    await logout();
    navigate("/login");
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" className="brand" aria-label="Secure Message Board home">
            <span className="brand-mark">
              <LockIcon size={18} />
            </span>
            <span className="brand-text">
              <span className="brand-name">Secure Message Board</span>
              <span className="brand-tag">End-to-end encrypted</span>
            </span>
          </Link>

          <nav aria-label="Main">
            <NavLink to="/" end>
              Guide
            </NavLink>
            <span className="nav-sep" aria-hidden="true" />
            <NavLink to="/encrypt">Encrypt</NavLink>
            <NavLink to="/decrypt">Decrypt</NavLink>
            <NavLink to="/lookup">Look up</NavLink>
            <span className="nav-sep" aria-hidden="true" />
            {session ? (
              <>
                <NavLink to="/messages">Inbox</NavLink>
                <NavLink to="/send">Send</NavLink>
              </>
            ) : (
              <>
                <NavLink to="/login">Log in</NavLink>
                <NavLink to="/register" className="nav-cta">
                  Create account
                </NavLink>
              </>
            )}
          </nav>

          {session && (
            <div className="user-chip">
              <span className="user-dot" aria-hidden="true" />
              <span className="user-name">{session.username}</span>
              <button
                type="button"
                className="icon-button"
                onClick={handleLogout}
                title="Log out"
                aria-label="Log out"
              >
                <LogOutIcon size={16} />
              </button>
            </div>
          )}
        </div>
      </header>

      <main className="container">
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/encrypt" element={<EncryptPage />} />
          <Route path="/decrypt" element={<DecryptPage />} />
          <Route path="/lookup" element={<LookupPage />} />
          <Route path="/lookup/:index" element={<LookupPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/messages" element={<MessagesPage />} />
          <Route path="/send" element={<SendPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>

      <footer className="site-footer">
        <div className="container">
          <p>
            All encryption, decryption, and signing happens in your browser. Your passphrase,
            plaintext, and private keys never leave this page. The server only gets cipher text and
            public keys.
          </p>
          <p>
            <a href="https://github.com/rworkstech/Message-Board" target="_blank" rel="noreferrer">
              Source code and design docs on GitHub
            </a>
          </p>
        </div>
      </footer>
    </div>
  );
}
