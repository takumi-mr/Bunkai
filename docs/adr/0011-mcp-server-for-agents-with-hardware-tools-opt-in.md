# ADR-0011: An MCP server for agents, with the hardware tools opt-in

- Status: Accepted
- Date: 2026-12-12

## Context

AI agents can analyze a binary on their own if they can call the analysis, record names and comments, and test their guesses on a running target.
The tools that control a debugger, a board or a serial console can damage a device or its data.

## Decision

- **Server.** `bunkai mcp` is a Model Context Protocol server over stdio (`bunkai-mcp`). It offers:
  - static analysis;
  - renaming and comments, saved to the sidecar file the GUI reads (ADR-0010);
  - AI naming (ADR-0012);
  - vulnerability findings (ADR-0014).
- **Hardware tools.** The debugger (GDB remote protocol) and the UART tools are offered only with `--allow-hw`. Destructive operations carry MCP's destructive annotations.
- **Journal.** Every operation is recorded in a journal, which can be written to a file (`--journal`).

Rejected alternatives:

- **An agent-specific HTTP API.** MCP is what agent clients already speak.
- **The Streamable HTTP transport first.** stdio needs no port or authentication. HTTP, to share a live session with the GUI, is planned.

## Consequences

- An agent's results appear in the GUI through the sidecar file. The two do not share a live session.
- A hardware tool cannot run unless the user started the server with `--allow-hw`. A finer, per-operation policy is still to be designed.
