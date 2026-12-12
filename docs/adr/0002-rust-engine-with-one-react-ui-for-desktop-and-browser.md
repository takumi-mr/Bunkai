# ADR-0002: A Rust engine, and one React UI for the desktop app and the browser

- Status: Accepted
- Date: 2026-12-12

## Context

Bunkai has to analyze large binaries quickly: about 30 MB and tens of thousands of functions, in seconds and on every core.
It also has to work as an installed desktop app and from a browser, for example on a remote machine.
The same engine serves the CLI, the MCP server and the GUI.

## Decision

- **Engine.** The engine is a Cargo workspace in Rust, edition 2024, with clippy warnings treated as errors.
  - Disassembly uses capstone.
  - Parallel work uses rayon.
- **UI.** The UI is one React + TypeScript (strict) code base, with zustand for state and Vite for the build. Its packages are managed with bun.
- **Two hosts.** The same UI runs in two hosts:
  - the Tauri 2 desktop app (`bunkai-app`);
  - the browser, served by `bunkai serve`. The built UI (`app/dist`) is embedded in the `bunkai` binary with rust-embed, so the browser version is a single file.

Rejected alternatives:

- **Electron.** It ships Chromium and Node.js, and the Rust engine would still be a separate process.
- **A native toolkit (Qt, egui).** There would be no browser version.
- **A JVM application, as Ghidra is.** Memory use and start-up time would be higher, and the engine would be harder to embed in the CLI and the MCP server.

## Consequences

- The UI is written once for both hosts, and the CLI, the MCP server and the GUI all use the same engine.
- Building the CLI needs the frontend toolchain, because the UI is embedded in it.
- On Linux, the desktop app needs WebKitGTK and the other Tauri system libraries.
- A UI change has to be checked in a browser with `task serve`.
