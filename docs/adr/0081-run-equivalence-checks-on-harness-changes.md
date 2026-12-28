# ADR-0081: Run equivalence checks on changes to the test harness

- Status: Accepted
- Date: 2026-12-28

## Context

ADR-0059 selects differential tests from changes to the decompiler crates. The test itself and its C inputs live in the CLI crate. A change to how the test shares analysis could therefore skip every comparison on its own pull request.

## Decision

Include `crates/bunkai/tests/equiv.rs` and files under `crates/bunkai/tests/equiv/` in the existing equivalence selection. Run the native test and both cross targets. Enabling them for every CLI change would also charge unrelated commands for these builds.

## Consequences

Changes to the harness now pay for the three checks before merge. The test shares one program per build and checks CLI output separately on a small sample. The required aggregate check and the full run on main stay the same.
