# ADR-0001: Record architecture decisions, and keep TODO.md to the work left

- Status: Accepted
- Date: 2026-12-12

## Context

About seventy pull requests in, most of Bunkai's design has settled, but the reasons for it are scattered.
They live in PR descriptions, commit messages, and the finished items of TODO.md, which had grown into a changelog of more than 300 lines.
Someone joining later cannot easily tell which choices are deliberate, which alternatives were tried, or which items are still open.

## Decision

- Architecture decisions are recorded as ADRs in `docs/adr/NNNN-kebab-case-title.md`.
  - Numbers are four digits, zero-padded and sequential.
  - Each ADR is a copy of `docs/adr/template.md` and is listed in `docs/adr/README.md`.
  - ADRs are written in English and have four short parts: Status (Proposed / Accepted / Deprecated / Superseded by ADR-NNNN), Context, Decision (including the main rejected alternatives), and Consequences.
- An ADR is required when a decision meets any one of these criteria:
  - It is costly to reverse: a data format, a protocol, a public API, or a way of persisting data.
  - It adds, replaces or removes a dependency.
  - It departs from the design documents, or chooses an approach they do not cover.
  - It changes the development flow or what CI requires: branch protection, required checks, the release process, or developer tools.
  - It rejects a strong alternative whose reasons are worth keeping.
- If unsure, write one when someone six months from now would ask "why is it like this?" and the code and PRs would not answer.
- No ADR is needed for bug fixes, refactoring within existing decisions, new tests, updates that align documents with decisions already made, naming, formatting, or local implementation choices.
- An ADR goes in the same PR as the change that implements it. A decision agreed before implementation is submitted from a `docs/` branch as Proposed.
- Accepted ADRs are immutable.
  - To change a decision, write a new ADR. In the old one, change only the Status line, to `Superseded by ADR-NNNN` or `Deprecated`.
  - Accepted ADRs are never deleted or renamed.
  - Typos and broken links may be fixed in a PR labelled `adr-amend`. The check then reports the edit as a warning instead of an error.
- `tools/adr/check.py` enforces these rules. It needs only Python 3's standard library. `task adr-check` runs it locally, and the workflow `.github/workflows/adr.yml` runs it in CI as two jobs:
  - **ADR Guard** reports duplicate numbers, titles (`# ADR-NNNN:`) whose number differs from the file name's, records missing from the index, and index entries whose Status differs from the record's.
  - **ADR Immutability**, on pull requests, compares Accepted records with the base branch.
- When parallel PRs take the same number, the PR merged second renumbers its ADR to the next free number and updates the references.
- When an ADR contradicts the design documents (README, `docs/`, the crate READMEs), they are updated in the same PR.
- TODO.md lists only work not yet done and notes that later work must not lose. Finished items are deleted, not ticked. History stays in git and the PRs, and the reasons stay in the ADRs.
- ADR-0002 to ADR-0018 record, after the fact, the decisions that were already implemented when this process started.

Rejected alternatives:

- **Keep the reasons in TODO.md and the PR descriptions.** This is what had stopped working: TODO.md became a changelog, and PR descriptions cannot be found by topic.
- **adr-tools or log4brains.** They add a shell or Node toolchain for what is a small set of checks.
- **Write the check as a Rust `xtask`.** CI would compile a Rust binary only to read Markdown, and the check would wait for the workspace's build cache.

## Consequences

- The reasons for the design can be found by topic, and CI catches broken numbering and edited decisions.
- Python 3 becomes a developer tool, for this check only. GitHub's runners already have it. On Windows it has to be installed.
- Making ADR Guard and ADR Immutability required checks is a branch-protection setting that a maintainer has to change on GitHub. The `adr-amend` label also has to be created in the repository.
- Writing an ADR is now part of PRs that meet the criteria.
