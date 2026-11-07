import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import EncryptPage from "./pages/EncryptPage.jsx";
import DecryptPage from "./pages/DecryptPage.jsx";

export default function App() {
  return (
    <div className="app">
      <header>
        <h1>Secure Message Board</h1>
        <nav>
          <NavLink to="/encrypt">Encrypt</NavLink>
          <NavLink to="/decrypt">Decrypt</NavLink>
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/encrypt" element={<EncryptPage />} />
          <Route path="/decrypt" element={<DecryptPage />} />
          <Route path="*" element={<Navigate to="/encrypt" replace />} />
        </Routes>
      </main>
      <footer>
        All encryption and decryption happens in your browser. Your passphrase and plaintext are
        never sent to a server.
      </footer>
    </div>
  );
}
