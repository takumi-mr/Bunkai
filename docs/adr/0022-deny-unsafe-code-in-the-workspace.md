# ADR-0022: Deny unsafe code in the workspace

- Status: Accepted
- Date: 2026-12-13

## Context

Bunkai parses untrusted binaries, so memory safety is part of its security. Almost all of the code is safe Rust, but nothing stopped new `unsafe` from being added. The few existing uses were a pty helper in a test, the SIGPIPE reset in the CLI, and the WebAssembly exports of `bunkai-emu`.

## Decision

Set `unsafe_code = "deny"` in `[workspace.lints.rust]`, inherited by every crate. A place that needs `unsafe` opts out with `#[allow(unsafe_code)]` and a comment that gives the reason. `forbid` was not chosen because it cannot be overridden, and three uses cannot be removed:

- the exports of `bunkai-emu` (`ffi.rs`), which need `#[unsafe(no_mangle)]` in edition 2024, and the test that drives them through raw memory the way the GUI does;
- `libc::signal(SIGPIPE, SIG_DFL)` in the CLI, which no safe API covers.

The pty helper of the `bunkai-debug` serial test used `libc`. It now uses `rustix`, a safe API, as a dev dependency, and `libc` is no longer a dev dependency of that crate.

Miri was not added: with so few uses, and none of them pointer manipulation Miri can run, it would catch little.

## Consequences

- New `unsafe` fails `task lint` until someone justifies it in review.
- A dev dependency (`rustix`) is added.
- The serial test runs only on Linux, as before.
