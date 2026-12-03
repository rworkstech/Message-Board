import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import EncryptPage from "./pages/EncryptPage.jsx";
import DecryptPage from "./pages/DecryptPage.jsx";
import LookupPage from "./pages/LookupPage.jsx";
import RegisterPage from "./pages/RegisterPage.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import MessagesPage from "./pages/MessagesPage.jsx";
import SendPage from "./pages/SendPage.jsx";
import { useSession } from "./session.jsx";

export default function App() {
  const { session } = useSession();

  return (
    <div className="app">
      <header>
        <h1>Secure Message Board</h1>
        <nav>
          <NavLink to="/encrypt">Encrypt</NavLink>
          <NavLink to="/decrypt">Decrypt</NavLink>
          <NavLink to="/lookup">Look up</NavLink>
          {session ? (
            <>
              <NavLink to="/messages">My messages</NavLink>
              <NavLink to="/send">Send</NavLink>
            </>
          ) : (
            <>
              <NavLink to="/register">Register</NavLink>
              <NavLink to="/login">Log in</NavLink>
            </>
          )}
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/encrypt" element={<EncryptPage />} />
          <Route path="/decrypt" element={<DecryptPage />} />
          <Route path="/lookup" element={<LookupPage />} />
          <Route path="/lookup/:index" element={<LookupPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/messages" element={<MessagesPage />} />
          <Route path="/send" element={<SendPage />} />
          <Route path="*" element={<Navigate to="/encrypt" replace />} />
        </Routes>
      </main>
      <footer>
        All encryption, decryption, and signing happens in your browser. Your passphrase,
        plaintext, and private keys never leave this page. The server only gets cipher text and
        public keys.
      </footer>
    </div>
  );
}
