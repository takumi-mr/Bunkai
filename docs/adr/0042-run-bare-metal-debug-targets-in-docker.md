# ADR-0042: Run optional bare-metal debug targets in Docker Compose

- Status: Accepted
- Date: 2026-12-15

## Context

Protocol fixtures cannot exercise real target descriptions, CPU stepping or the
translation from GDB RSP to JTAG. Physical boards are not always available.

## Decision

Use an optional Compose environment with small bare-metal ELF programs. Connect
to QEMU directly for Cortex-M3, RV32 and RV64. For virtual JTAG use OpenOCD
with Spike's remote bitbang interface. QEMU's GDB stub speaks RSP and cannot
serve as the JTAG adapter for this path. Pin the Spike source revision and keep
these tools out of the normal development image and required CI checks.

## Consequences

Developers can repeat the same connection tests without USB or privileged
containers. Building Spike adds initial build time. The simulations do not
validate board-specific reset, physical SWD, or Black Magic Probe behavior.
