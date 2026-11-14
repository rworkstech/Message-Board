import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import EncryptPage from "./pages/EncryptPage.jsx";
import DecryptPage from "./pages/DecryptPage.jsx";
import LookupPage from "./pages/LookupPage.jsx";

export default function App() {
  return (
    <div className="app">
      <header>
        <h1>Secure Message Board</h1>
        <nav>
          <NavLink to="/encrypt">Encrypt</NavLink>
          <NavLink to="/decrypt">Decrypt</NavLink>
          <NavLink to="/lookup">Look up</NavLink>
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/encrypt" element={<EncryptPage />} />
          <Route path="/decrypt" element={<DecryptPage />} />
          <Route path="/lookup" element={<LookupPage />} />
          <Route path="/lookup/:index" element={<LookupPage />} />
          <Route path="*" element={<Navigate to="/encrypt" replace />} />
        </Routes>
      </main>
      <footer>
        All encryption and decryption happens in your browser. Only the cipher text, salt, and IV
        are sent to the server. Your passphrase and plaintext never leave this page.
      </footer>
    </div>
  );
}
