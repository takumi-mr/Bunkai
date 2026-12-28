# ADR-0080: Declare required and alternative inputs for source rules

- Status: Accepted
- Date: 2026-12-28

## Context

The Python route grouped checks into syntax and taint batches. A rule could not request source text together with a choice of syntax tree or analysis IR. Both batches also parsed the same text independently.

## Decision

Reuse the requirements of ADR-0037. A source rule can declare a list of `Need::One` and `Need::Any` through `Needs::Inputs`. The route passes one typed input per requirement to the callback in declaration order. The first available alternative wins. Keep the existing syntax and taint batches so the catalog does not perform an independent data-flow analysis per rule.

Store source files and Python syntax trees as separate artifacts. Lowering can use existing trees. Requiring retained trees for all lowering would increase the memory cost of IR-only scans.

## Consequences

Language and CWE filtering precede planning. A missing required input fails planning. An available tree with a parse error is still a tree, so a check can inspect partial results. A scan requesting trees retains them for the language batch. Consumers matching on `Needs` must handle the new variant. Checks receive only declared inputs, without access to the mutable artifact store.
