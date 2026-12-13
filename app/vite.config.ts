import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Tauri expects a fixed port; in browser dev mode /api is proxied to `bunkai serve`.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**"] },
    proxy: { "/api": "http://127.0.0.1:8765" },
  },
  envPrefix: ["VITE_", "TAURI_ENV_"],
  // the emulator runs in a module worker
  worker: { format: "es" },
  build: { target: "es2022", sourcemap: false },
});
