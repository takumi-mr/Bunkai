# ADR-0052: Explore hybrid static and dynamic analysis of functions

- Status: Proposed
- Date: 2026-12-16

## Context

The decompiler is purely static. Where it fails, the output shows it: a `goto` the structurer could not remove, an indirect jump whose targets are unknown, an instruction that was not lifted (`__bunkai_unlifted`), a value read before it is set. These places tend to cluster in a few functions (dispatchers, obfuscated or virtualized code, hand-written assembly, large switch tables), and static analysis has no more to give there.

Running such a function on concrete inputs can answer what static analysis cannot: where an indirect jump goes, which path a given input takes, and whether the pseudo-C returns what the machine code returns.

The existing emulator (`bunkai-emu`, ADR-0013) does not fit as it is. It runs RISC-V RV32IMC without an OS (no floating point, no dynamic linking, no library calls), and it is meant for stepping through a program in the UI. The differential test (`equiv`) already compares the recompiled C with the original, but only for sample programs built by us, under Docker, with a C compiler.

Two sources of truth are available, and they fail differently:

- **The lifted LLVM IR** exists for every architecture the lifter supports, and it can be interpreted without writing a CPU model. But a lifting bug is in the IR as well, so it cannot check the lifter.
- **The machine code** is the ground truth. Executing it needs a CPU model per architecture, which is expensive (x86-64 with SSE and x87 most of all).

## Decision

This ADR proposes to use both, each where it is strong, and to run them only on functions that static analysis flags. The design is to be settled in the pull requests that implement it.

- **Selection.** Only functions with a measurable sign of trouble are candidates: `goto` count above a threshold, an indirect jump with no resolved targets, unlifted instructions, or a failed structuring. Nothing is executed by default. The user, or an agent, asks for a function.
- **Backend 1: IR interpreter (the default).** The lifted, unoptimized IR is interpreted in process over a virtual address space built from the loaded image. It serves the uses that do not depend on the lifter being right:
  - resolving the targets of indirect jumps and switch tables by running the code that computes them;
  - recording which blocks and edges a set of inputs reaches, to add observed edges to the CFG as hints;
  - comparing the interpreter with the decompiled C (the structurer and the legalizer can be wrong while the IR is right).
- **Backend 2: machine-code emulation (a check on the lifter).** `bunkai-emu` gets CPU models one architecture at a time, starting with the one that is cheapest and most useful, and runs the same inputs. A difference between the two backends points at a lifting bug. This backend is optional and may stay partial: an instruction it does not know stops the run, as in the existing emulator.
- **Calls out of the function.** Library and imported functions are replaced by host models chosen from the prototype catalog (`strlen`, `memcpy`, `malloc`, `sqrt`, ...). A call to a function of the binary is run, up to a depth limit. A call to anything else stops the run and says why. System calls are virtual and recorded, never passed to the host.
- **Inputs.** Arguments come from the recovered prototype: integers from a small set of interesting values plus random ones, pointers to virtual buffers, `double` / `float` from the same kinds of values as `equiv` uses. The caller can also give them.
- **Safety.** Nothing runs natively. The interpreter and the emulator have an instruction limit, a memory limit and no access to the host, as in ADR-0013 and ADR-0025.
- **Results.** The output of a run is data: the path taken, the values observed at indirect jumps, the result and the memory writes, the point where it stopped. The CFG and the decompiler may use observed targets only as marked hints, never as proof: a jump target seen in one run is not the set of all targets.

Rejected alternatives:

- **Only the IR interpreter.** It is the cheapest, but a lifting bug is invisible to it, and the lifter is where the remaining risk is. It stays the default for that reason, not the only backend.
- **Only machine-code emulation.** It is the best check, but needs a full CPU model per architecture before the first useful result, and the interpreter gives the jump resolution sooner.
- **Unicorn or QEMU.** Rejected in ADR-0013: they are C code bases that are hard to build for the targets we ship, and they would run in a different place than the rest of the analysis.
- **Run the target natively under a debugger.** It executes untrusted code on the host. Live targets are handled by the debugger connection (ADR-0011), which stays separate.
- **Symbolic execution.** It covers paths where a run covers one, but it needs a solver dependency and a memory model, and it is a larger decision. It can be added behind the same interface later.
- **Run everything.** Executing every function costs time and gives noise from functions that need real inputs. Selection by static signs keeps the cost proportional to the problem.

## Consequences

- **Good.**
  - Indirect jumps and switch tables that static analysis cannot resolve get targets, which removes `goto` and fills the CFG.
  - A function's decompiled C can be checked against the IR (and the machine code) without a C compiler, on a user's own binary.
  - Lifting bugs show up as differences between the two backends, as `equiv` does for the samples, but on real binaries.
- **Bad.**
  - A new execution engine to maintain, with host models for library functions that must match the catalog.
  - Coverage is whatever the inputs reach. Observed targets are hints, not facts.
  - Machine-code emulation is a large piece of work per architecture, and starts partial.
- **Open questions** (to be settled before this is Accepted):
  - Where the interpreter lives: a new crate, or `bunkai-llvm`.
  - Which architecture gets a machine-code CPU model first.
  - How observed targets are stored and shown (in the project file, marked as observed).
  - How the interface reaches the CLI, the GUI and MCP (`emu_*` tools in ADR-0025).
  - The thresholds that select a function.
- **Left to do (TODO.md).** The implementation, in stages: the interpreter and the host models, jump resolution, the differential check against the C, and the machine-code backend.
