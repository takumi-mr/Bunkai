# ADR-0064: Dual-license the project under MIT OR Apache-2.0

- Status: Accepted
- Date: 2026-12-18

## Context

The workspace declared `license = "Apache-2.0"` but the repository had no license file, so nobody could tell under which terms the code may be used. ADR-0047 ships the licenses of the dependencies; the project's own license was not shipped or shown anywhere.

## Decision

- **License the project under `MIT OR Apache-2.0`**, at the choice of the user. This is the convention of the Rust ecosystem, and most of the dependencies (see `THIRD_PARTY_LICENSES.md`) use the same pair, so no one has to reason about a mix.
  - `LICENSE-MIT` and `LICENSE-APACHE` at the repository root; `license = "MIT OR Apache-2.0"` in `[workspace.package]` (all crates inherit it).
  - The copyright holder is "Bunkai contributors".
- **Show it in the app.** An About dialog (header button) shows the name, the version (desktop only), the license, and on request `THIRD_PARTY_LICENSES.md`, which the web build imports as a separate lazy chunk.
- `THIRD_PARTY_LICENSES.md` is regenerated, since the workspace crates move from the Apache-2.0 list to the dual-licensed one.

Rejected alternatives:

- **Apache-2.0 only.** Its patent grant is valuable, but it is not compatible with GPLv2 projects; MIT as an alternative removes that barrier.
- **MIT only.** No explicit patent grant.

## Consequences

- **Gains.** Clear terms for users and contributors; compatible with GPLv2 and Apache-2.0 consumers.
- **Costs.** Contributions are accepted under both licenses (stated in the README). Releases up to now were published without a license file.
- **Left to do.** Put the license files in the installers (the notice file is already bundled).
