# ADR-0074: Recover the WebAssembly shadow stack as one frame object

- Status: Accepted
- Date: 2026-12-25

## Context

What needs an address cannot live in a WebAssembly local. Compilers for C, C++
and Rust keep it on a stack in the linear memory, with the top of the stack in
a global variable. The decompiler showed this as arithmetic on that global and
as loads and stores with a constant offset, which hides the variables of about
a third of the functions of Pyodide and half of those of our emulator.

A module does not say where one variable in the frame ends and the next one
begins. In Pyodide, about five of six frames give an address to a callee, and
about half of the offsets that are read or written lie above such an address.

## Decision

Follow the stack pointer and the addresses made from it over the control flow
graph, and replace them with one byte array, `frame`. This is the form that the
native decompiler gives its frames, so the printer names the fields and splits
off variables with the rules that already exist: only what lies below every
address that leaves the function becomes a variable of its own.

Leave a function as it is when the stack pointer is not understood completely:
it must take one constant amount, give it back on every return, be known at
every call, and every constant address must lie inside the frame. The stack
pointer of a module is the global that most functions use in this way. Names
are not required, because release builds do not have them.

Rejected alternatives:

- One variable for each offset. A callee may write past the start of what it is
  given, so this would show code that behaves differently for most functions.
- A separate representation for Wasm frames, with the width in the field name.
  The output would differ from native code, and the layout rules would exist
  twice.
- Removing only the lines that move the stack pointer. The addresses would
  then start from an undefined variable.

## Consequences

- Frames in Wasm and native code read the same, and improvements of the shared
  passes reach both.
- Reads and writes of the frame stay in the order of the code. Nothing is
  moved over a call because it is in the frame.
- Functions with a stack of variable size, and some with exception handlers,
  still show the global variable.
- The shared pass that splits the frame is slow for very large frames.
