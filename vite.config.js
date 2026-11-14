import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    // Forward API calls to the FastAPI server, so the browser sees one origin and
    // the API doesn't need CORS.
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
  test: {
    environment: "node", // Node 20+ provides the same crypto.subtle API as browsers
    testTimeout: 30_000, // each test runs 600,000 PBKDF2 iterations
  },
});
