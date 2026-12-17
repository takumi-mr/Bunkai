# ADR-0060: Unpack packed binaries before analysis

- Status: Proposed
- Date: 2026-12-17

## Context

A packed binary hides its code: the file holds a small stub and a compressed or encrypted payload, and the real code appears only in memory after the stub has run.
Static analysis of such a file sees the stub, a few imports (`LoadLibrary`, `GetProcAddress`, `VirtualProtect`), and high-entropy data.
Function detection, the decompiler, signatures (ADR-0015) and the vulnerability detectors all give empty or misleading results, and nothing in the output says why.

The part that cannot be solved statically is the unpacking itself: for anything but a fixed container format, the payload exists only after code has run.
Bunkai now has a sandboxed emulator (ADR-0052, ADR-0057) that can run code without touching the host, so the dynamic half is available.
The pipeline (ADR-0037) has typed stages, so the work can be a stage in front of the loader instead of a special case in each consumer.

## Decision

Add an **unpack stage** in front of loading: `Bytes → Bytes`, optionally producing a new project file derived from the original.

- **Detection first, and reported.**
  The loader's information (`bunkai info`, API, MCP) gains a `packing` verdict: known packer signatures, section names, high entropy in executable sections, a nearly empty import table, an entry point outside the first section.
  A suspected packed file says so, so an empty analysis is explained.
- **Two kinds of unpacker, tried in this order.**
  1. *Format unpackers* for fixed containers (UPX first). They are deterministic and lossless: they read the container and rebuild the file, with no code run. They run automatically.
  2. *Emulation unpacking* for the rest. The stub runs in the emulator under limits (instructions, wall time, memory); the unpacker watches writes to memory that is executed afterwards, takes the first transfer of control into such memory as the candidate original entry point, and dumps the image. It runs only when asked (CLI flag, API field, MCP argument), because it is costly and its result is a guess.
- **Never run on the host.** Unpacking runs only in the emulator. Where the stub needs an API the models of ADR-0057 do not cover, the run stops and reports where, instead of falling back to native execution.
- **Output is a derived project file**, in the way ADR-0048 keeps the native libraries of an APK: the original stays, the unpacked image is a second entry with provenance `Unpacked { by, original_hash, oep }`.
  The unpacked image keeps the original image base and section addresses where it can, so that addresses in notes and traces stay valid; a rebuilt import table is part of the result.
- **Layers.** The result is checked again, up to a small depth (default 3), because packers nest.
- **Cache.** The result is keyed by the hash of the input and the unpacker version (ADR-0023).
- **Plugins.** An unpacker is a plugin kind (ADR-0035), so a format unpacker can be added without a change to the engine.

Rejected:

- *Running the file in a real sandbox or VM and dumping it.* More faithful, but it needs a virtualisation dependency per OS and puts malware on a machine, which is the opposite of the emulator's reason to exist.
- *Leave unpacking to the user (dump with another tool, open the dump).* It keeps the engine simple, but the user gets no explanation and no link between the dump and the original.
- *Unpack automatically with the emulator.* A wrong guess would silently replace the file the user opened; the detection verdict plus an explicit request keeps the choice with the user.
- *Devirtualising protectors (VMProtect, Themida).* The payload is a custom virtual machine, not packed code. This is a different problem (a plugin architecture for the VM, ADR-0035) and is out of scope.

## Consequences

- Packed files become analysable, and an empty result is explained instead of silent.
- The emulator becomes part of the load path for some files, so its gaps (unmodelled APIs, unsupported instructions) show up as unpacking failures. These are reported with the address where the run stopped.
- An emulated dump can have a damaged import table or a wrong entry point. The result is marked `Unpacked` with the evidence (the write-then-execute region), and the user can supply the entry point by hand.
- Anti-emulation tricks (timing checks, environment checks) will defeat some stubs. This is accepted; the limits make failure cheap.
- Left for later: a catalogue of format unpackers beyond UPX, import reconstruction when the stub resolves APIs by hash, dumping several regions for stubs that unpack in stages, and a GUI action for "unpack and open".
