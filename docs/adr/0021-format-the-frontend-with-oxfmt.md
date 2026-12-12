# ADR-0021: Format the frontend with oxfmt

- Status: Accepted
- Date: 2026-12-13

## Context

The Rust code is checked by `cargo fmt --check` and `clippy -D warnings` in CI. The frontend had a linter (oxlint) but no formatter, so its style depended on each author.

## Decision

Add `oxfmt` as a dev dependency of `app/` and run it through `task fmt` and `task fmt:check` (the latter runs in CI before lint). It is from the same project as oxlint, needs no plugins, and is fast. Prettier and Biome were not chosen because they add a second toolchain next to oxlint.

The configuration is `app/.oxfmtrc.json`: LF line endings, 120 columns and no parentheses around a single arrow parameter, which match the existing code. Only TypeScript is formatted. CSS, JSON, Markdown, HTML, the Tauri crate and the generated `schema.d.ts` are ignored: formatting the hand-written compact CSS would rewrite most of it. `.gitattributes` forces LF for the frontend sources, because oxfmt has no auto line-ending mode and Windows checkouts convert to CRLF.

Rust keeps rustfmt and clippy. Clippy and rustc lints are declared in `[workspace.lints]` of the root `Cargo.toml` and inherited by every crate. The rustfmt style is spelled out in `rustfmt.toml` (stable options only, equal to the 2024 style edition defaults, so no code is reformatted).

## Consequences

- One large formatting diff lands once; later diffs stay small. Run `git blame --ignore-rev` on it if needed.
- Contributors need `bun install` before `task fmt:check`.
- CSS style is not enforced.
