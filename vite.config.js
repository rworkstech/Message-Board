import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "node", // Node 20+ provides the same crypto.subtle API as browsers
    testTimeout: 30_000, // each test runs 600,000 PBKDF2 iterations
  },
});
