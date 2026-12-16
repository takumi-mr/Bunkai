# ADR-0057: Run models of library functions at the import slots

- Status: Accepted
- Date: 2026-12-17

## Context

ADR-0052 runs single functions in the emulator. Most functions call the C library (`strlen`, `memcpy`, `malloc`, `printf`), and the libraries are not in the image. A call through a GOT / IAT slot or a PLT stub went to whatever the file holds there: the lazy-binding code, or zero. The run then ended in a fault that says nothing about the cause.

The decompiler already names the imports and knows their prototypes. The emulator (`bunkai-emu`) has no dependency on the analysis crates (ADR-0013), and it has to stay that way to build for WebAssembly.

## Decision

- **Binding.** `Machine::bind_import(name, slot, stub)` writes an address where no memory is mapped into the import slot (or hooks the stub when the slot is not in the image). When the pc arrives there, the machine does not fetch an instruction: it runs the model of the function and returns to the caller, as the real function does. A call counts as one instruction and obeys step over and step out.
- **Models are keyed by name**, after removing the decorations of the platforms (`@GLIBC_2.2.5`, a leading underscore, `__..._chk`). The first set covers what small programs use: string and memory functions, `malloc` and its family, `ctype` and its tables, `errno`, `gettext`, `atoi` / `strtol`, `exit`, `read` / `write` on the standard streams, and `printf` / `puts` / `sprintf` / `snprintf` with the common conversions. Arguments are read by the calling convention of the machine; `printf` reads its variable arguments the same way.
- **Output and memory stay inside the sandbox.** A model reads and writes the machine's memory and appends to its output, and nothing else. `malloc` hands out blocks from a bump heap in the machine's memory.
- **Models find errors.** A `free` of something that is not a live block, an `abort`, a `__stack_chk_fail`, a format that is not modeled, or a read of unmapped memory stops the run with [`Stop::Import`] and a note. A function without a model stops the run the same way and names the import. A model never guesses.
- **The trace lists the calls** (name, first arguments, result), and the MCP tool `emu_call` shows them with the strings that the arguments point to.

Rejected alternatives:

- **Load the real libraries** (the program's `libc.so.6`, or the ones next to the file). It would run the real code, but it needs a dynamic loader (relocations, TLS, `IRELATIVE` symbols, `cpuid` dispatch), and the C library uses instructions that the emulator does not have. It also runs code that the user did not ask to run. It can be added for libraries that sit next to the file, behind the same binding.
- **Use the prototype catalog of the decompiler for the models.** The catalog describes types, not behavior, and the dependency would tie `bunkai-emu` to the analysis crates.
- **Hook the PLT stubs only.** Calls that go through the slot directly (`-fno-plt`, PE `call [IAT]`, Mach-O stubs) would be missed.

## Consequences

- **Good.** Functions that call the C library run to the end on the three architectures of the samples, and the calls show up in the result. Memory errors in the program (double free) are reported with their cause.
- **Bad.**
  - A model is an approximation of the real function: no locale, no `errno`, no buffering, `malloc` never reuses a block, and the heap has no guard between blocks (an overflow into the next block is not seen).
  - Floating-point arguments and results are not modeled, so `printf("%f")` and `sqrt` stop the run.
  - The models must be kept in line with the functions that the programs really use.
- **To do.** See TODO.md: floating-point models, more functions (`qsort`, `getenv` values, file I/O as an empty world), and the libraries next to the file.
