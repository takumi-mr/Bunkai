# ADR-0045: Build OpenOCD with Spike trigger support for debug tests

- Status: Accepted
- Date: 2026-12-15

## Context

The Ubuntu 24.04 OpenOCD 0.12.0 package detected four triggers in the Spike
target from ADR-0044 but could not allocate a write watchpoint. A connection
and a single step alone did not catch repeated stops at the same store.

## Decision

Build OpenOCD and its matching Jim Tcl revision from pinned sources for the
virtual JTAG image. Exercise real trigger allocation rather than substituting
software polling. Add an AArch64 QEMU sample built with cross-binutils to
cover a second ARM execution state. Keep the tests optional and verify the
sample marker before changing target state.

## Consequences

The first image build takes longer. The tests can check the counter after
each resume, but cannot establish the trigger timing of a physical target.
Serial tests use a Linux pseudo-terminal and do not validate USB enumeration
or probe firmware.
