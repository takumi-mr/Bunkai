# ADR-0052: Explore hybrid static and dynamic analysis of functions

- Status: Accepted
- Date: 2026-12-17

## Context

The decompiler is purely static. Where it fails, the output shows it: a `goto` the structurer could not remove, an indirect jump whose targets are unknown, an instruction that was not lifted (`__bunkai_unlifted`), a value read before it is set. These places tend to cluster in a few functions (dispatchers, obfuscated or virtualized code, hand-written assembly, large switch tables), and static analysis has no more to give there.

Running such a function on concrete inputs can answer what static analysis cannot: where an indirect jump goes, which path a given input takes, and whether the pseudo-C returns what the machine code returns.

The emulator (`bunkai-emu`, ADR-0013) was built for stepping through a program. It runs RV32IMAC, RV64IMAC and parts of ARM64 and x86-64, including most of the code that compilers emit for x86-64. It had no way to run one function on given inputs and hand back what happened. The differential test (`equiv`) compares the recompiled C with the original, but only for sample programs built by us, under Docker, with a C compiler.

Two sources of truth are available, and they fail differently:

- **The machine code** is the ground truth. Executing it needs a CPU model per architecture, which `bunkai-emu` already has for part of each.
- **The lifted LLVM IR** exists for every architecture the lifter supports, and it can be interpreted without writing a CPU model. But a lifting bug is in the IR as well, so it cannot check the lifter.

## Decision

Use both, machine code first, and keep one core: the debugger-style `Machine` of `bunkai-emu` gets an entry and an exit for analysis.

- **Entry.** `Machine::call` runs one function: integer and pointer arguments placed by the calling convention (System V and Microsoft x64, AAPCS64, RISC-V), a return address where nothing is, a stack and thread-local storage.
- **Exit.** The result of a run is data: how it stopped, the result register, the instructions that ran and the targets of the indirect jumps and calls. The first interface is the MCP tool `emu_call`, which also returns the buffers passed by pointer.
- **Safety.** Nothing runs natively. A run has an instruction limit and a memory limit and no access to the host, as in ADR-0013 and ADR-0025.
- **Observed targets are hints, never proof.** A target seen in one run is not the set of all targets. The CFG and the decompiler may use them only as marked hints.
- **Next stages**, each in its own pull request:
  - calls out of the function: imported functions are replaced by host models chosen from the prototype catalog (`strlen`, `memcpy`, `malloc`, ...); a call to anything else stops the run and says why; system calls stay virtual;
  - observed targets added to the CFG as hints;
  - an interpreter for the lifted IR, for the architectures without a CPU model and to tell a lifting bug from a structuring bug.
- **Selection.** Nothing is executed by default. The user, or an agent, asks for a function. Choosing functions automatically (by `goto` count, unresolved jumps or unlifted instructions) is left to a later decision.

Rejected alternatives:

- **The IR interpreter first.** It was proposed as the default while the emulator ran only RV32IMC. With x86-64 and ARM64 in `bunkai-emu`, jump targets can be observed without building a second engine, and a lifting bug cannot hide in the result.
- **Only one of the two.** Machine code needs a CPU model for every architecture; the IR cannot check the lifter.
- **Unicorn or QEMU.** Rejected in ADR-0013: they are C code bases that are hard to build for the targets we ship, and they would run in a different place than the rest of the analysis.
- **Run the target natively under a debugger.** It executes untrusted code on the host. Live targets are handled by the debugger connection (ADR-0011), which stays separate.
- **Symbolic execution.** It covers paths where a run covers one, but it needs a solver dependency and a memory model, and it is a larger decision. It can be added behind the same interface later.

## Consequences

- **Good.**
  - Indirect jumps that static analysis cannot resolve get observed targets.
  - An agent can test what a function does on a user's own binary, without a C compiler.
- **Bad.**
  - The CPU models start partial: an instruction they do not know stops the run.
  - Host models for library functions are a new thing to maintain, and they must match the catalog.
  - Coverage is whatever the inputs reach.
- **Open**, for later records: how observed targets are stored and shown, how the CLI and the GUI reach a run, and how functions are selected.
- **To do.** The next stages are listed in TODO.md. The emulator is checked against hand-written expectations; using it as the reference for the lifter needs a differential test against real processors.
