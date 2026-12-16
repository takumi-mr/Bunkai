# ADR-0056: Track x87 control and status in the register journal

- Status: Accepted
- Date: 2026-12-16

## Context

The binary64 stack in ADR-0055 needs guest-visible rounding for integer stores, and code can read the status word after a conversion or a trigonometric operation.

## Decision

Append control and status words to the CPU register list. Derive TOP from the existing contiguous stack depth and journal the other status bits. Apply the guest rounding control to FRNDINT and FIST(P), and keep FISTTP independent of it. Use local binary64 functions for the supported transcendental operations. Changing the host floating-point environment would leak state across machines and would not work uniformly in Wasm.

## Consequences

Reverse stepping restores control state and sticky flags with the stack. Precision remains binary64, and transcendental results can vary by platform. Only selected exception flags are modeled. Unmasked invalid or inexact integer conversions stop as unsupported before writeback. General exception delivery and precision control remain open.
