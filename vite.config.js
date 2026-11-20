import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Content-Security-Policy for the built app: only scripts, styles, and API calls from our own
// origin. If an attacker manages to inject markup, the browser still refuses to run inline or
// third-party scripts, which protects the in-memory private keys (see user-keys-writeup.md).
// The dev server can't use it, because Vite's hot reload injects an inline script.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

const API_PROXY = {
  // Forward API calls to the FastAPI server, so the browser sees one origin and
  // the API doesn't need CORS. Same origin also lets the SameSite=Strict session cookie work.
  "/api": "http://127.0.0.1:8000",
};

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: API_PROXY,
  },
  preview: {
    proxy: API_PROXY,
    headers: {
      "Content-Security-Policy": CSP,
      "X-Content-Type-Options": "nosniff",
    },
  },
  test: {
    environment: "node", // Node 20+ provides the same crypto.subtle API as browsers
    testTimeout: 30_000, // each test runs 600,000 PBKDF2 iterations
  },
});
