import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";
import { defineConfig, type Plugin } from "vite";

// The Python loader resolves its wasm, stdlib and lockfile relative to indexURL.
function pythonRuntime(): Plugin {
  const files = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];
  const read = (name: string) => readFileSync(new URL(`./node_modules/pyodide/${name}`, import.meta.url));
  return {
    name: "bunkai-python",
    configureServer(server) {
      server.middlewares.use("/python-runtime", (req, res, next) => {
        const name = req.url?.slice(1) ?? "";
        if (!files.includes(name)) return next();
        res.setHeader(
          "Content-Type",
          name.endsWith(".mjs")
            ? "text/javascript"
            : name.endsWith(".wasm")
              ? "application/wasm"
              : "application/octet-stream",
        );
        res.end(read(name));
      });
    },
    generateBundle() {
      for (const name of files) {
        this.emitFile({ type: "asset", fileName: `python-runtime/${name}`, source: read(name) });
      }
    },
  };
}

// Tauri expects a fixed port; in browser dev mode /api is proxied to `bunkai serve`.
export default defineConfig({
  plugins: [react(), pythonRuntime()],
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
