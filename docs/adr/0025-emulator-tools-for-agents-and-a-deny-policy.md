# ADR-0025: Emulator tools for agents without --allow-hw, and a deny policy for operations

- Status: Accepted
- Date: 2026-12-13

## Context

An agent that analyzes a binary on its own needs to test its guesses by running the code. Until now it could only run code through the debugger tools. Those tools need `--allow-hw`, run the target natively (gdbserver) or drive real hardware, and so cannot be left on for unattended work.

ADR-0011 also left open a finer, per-operation policy than `--allow-hw`. A user who lets an agent debug a board may still want to forbid flashing or resetting it, or writing to its memory.

## Decision

- **Emulator tools.** `bunkai mcp` offers `emu_*` tools that run the open program in `bunkai-emu` inside the server process:
  - start at the entry point or a symbol;
  - run, optionally until an address;
  - step into / over / out, and step back with the history;
  - breakpoints and watchpoints;
  - read and change registers and memory.
- **No `--allow-hw` for them.** The emulator interprets the instructions. A program can only touch the memory it was given, within a total limit. Its only system calls are `exit`, `write` (to a buffer) and `read` (always at end of input). It touches no file, process, device or network. The workspace denies `unsafe` code (ADR-0022). The tools are therefore not marked `hw`, and their annotations say that they are not destructive.
- **File addresses.** The program is loaded at the addresses of its sections, with no load bias. The emulator tools take the same addresses and names as the static analysis tools.
- **Deny policy.** `bunkai mcp --deny RULE` (repeatable, or comma separated) refuses operations. A rule is one of:
  - a tool name or a glob (`debug_*`);
  - a group: `@hw`, `@destructive`, `@write` (anything that is not read-only);
  - `TOOL:COMMAND`: a glob over the text that the tool sends to the target. This applies to the command of `debug_monitor` and the text of `uart_write`, as in `debug_monitor:flash*` and `uart_write:*erase*`.
- **How a rule is applied.** A tool that a rule refuses completely is left out of `tools/list`. A call that a rule refuses fails with the rule's text and is recorded in the journal. The policy only refuses: `--allow-hw` is still what enables the hardware tools.

Rejected alternatives:

- **Run the emulator in a separate process or in WebAssembly (wasmtime) inside the server.** The emulator has no I/O to isolate, so another layer would only add a dependency and a protocol.
- **Require `--allow-hw` for the emulator too.** The flag guards devices and native processes. Requiring it here would make unattended runs choose between no execution at all and native execution.
- **An allow-list policy, or a configuration file.** A short deny list on the command line covers the cases asked for so far: no flashing, no resets, no writes. It goes where the server is registered with the agent (`claude mcp add ... --deny ...`). An allow-list or a file can be added later without changing how rules are written.
- **Ask the human through MCP elicitation for each destructive call.** Not every client supports elicitation. A refusal by policy works with every client.

## Consequences

- An agent can check a hypothesis by executing code without any opt-in, but only for the instruction sets that `bunkai-emu` implements (RV32IMC for now).
- `bunkai-mcp` now depends on `bunkai-emu`.
- Command rules match text, so they can be bypassed by a command that has the same effect under another name, such as an OpenOCD alias or a U-Boot script. To forbid all commands, deny the whole tool.
- A long emulator run blocks the stdio server. The tools cap a call at 50 million instructions.
