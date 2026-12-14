# ADR-0031: Merge Proposed ADRs, and accept them in the PR that implements them

- Status: Accepted
- Date: 2026-12-14

## Context

ADR-0001 lets a decision agreed before implementation be submitted from a `docs/` branch as Proposed, but it does not say whether such a PR may be merged.
Larger decisions, such as ADR-0028 to ADR-0030, are agreed first and implemented over many PRs. Keeping the proposal open until the code is ready leaves the agreed design outside `main`, where later PRs and TODO.md cannot link to it.

This ADR adds to ADR-0001. The rest of ADR-0001 still applies.

## Decision

- **Merging.** A PR from a `docs/` branch may merge an ADR into `main` with the Status Proposed, once the decision is agreed in its review.
- **Editing.** While an ADR is Proposed, its body may be edited, for example when the implementation shows that a part of the decision has to change.
- **Accepting.** The PR that first puts the decision into the code changes the Status to Accepted, in the record and in the index. From then on the record is immutable, as ADR-0001 says.
  - When the implementation takes several PRs, the parts not yet done are listed in TODO.md.
  - The design documents (README, `docs/`, the crate READMEs) are updated in the PR that accepts the ADR, not while it is Proposed, because they describe what is implemented.
- **Abandoning.** A Proposed ADR that will not be implemented becomes Deprecated. It is not deleted, so that its number is not reused and the reasons stay findable.
- `tools/adr/check.py` needs no change: it already allows Proposed records on `main`, edits of their bodies, and their move to Accepted or Deprecated.

Rejected alternatives:

- **Keep the proposal unmerged until the implementation is ready.** The agreed design would stay outside `main` for weeks, and parallel PRs could take its numbers.
- **Merge the proposal as Accepted.** The record would become immutable before the implementation could show what has to change.
- **Supersede ADR-0001.** Only one rule is added, and a full copy of ADR-0001 would add nothing.

## Consequences

- Agreed decisions are on `main` before their code, and the implementing PRs and TODO.md can link to them.
- `main` can hold decisions that are not implemented yet. A reader has to check the Status: only Accepted records describe the code.
- A Proposed record can be left behind if its implementation stalls. TODO.md keeps the work visible.
