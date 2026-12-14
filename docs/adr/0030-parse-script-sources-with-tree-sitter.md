# ADR-0030: Parse script sources with tree-sitter

- Status: Accepted
- Date: 2026-12-14

## Context

Scanning Python sources (ADR-0029) needs a parser that gives positions for every node and keeps going after syntax errors, since CTF code and fragments are not always valid.
Other script languages (JavaScript, shell, PHP) are likely to follow.

## Decision

Parse script sources with the `tree-sitter` crate and one grammar crate per language, starting with `tree-sitter-python`. Each front end walks the concrete syntax tree and builds its own scopes and analysis IR (ADR-0028).

Rejected alternatives:

- **The Python parser of Ruff.** It is fast and written in Rust, but it is developed for Ruff and is not published to crates.io as a supported library, and it covers Python only.
- **`rustpython-parser`.** It is no longer maintained on its own, and it covers Python only.
- **Writing a parser.** The grammar of Python changes with each release, and the work would repeat for every language.

## Consequences

- Each new language needs only a grammar crate and a front end.
- The grammars are C code, so building needs a C compiler on every platform the release builds for. `unsafe` stays inside the dependency, as ADR-0022 allows.
- The concrete syntax tree is untyped. Each front end checks node kinds by name, and a grammar update can rename them, so grammar versions are pinned and updated with tests.
- The grammar may lag behind new Python syntax. Such code parses with error nodes, and the front end skips them.
