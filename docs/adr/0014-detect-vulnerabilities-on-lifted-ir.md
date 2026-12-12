# ADR-0014: Detect vulnerabilities on the lifted LLVM IR, with evidence and confidence

- Status: Accepted
- Date: 2026-12-12

## Context

Users want candidates for vulnerabilities in binaries without source code: dangerous calls, format strings, buffer overflows, and lifetime errors.
Detectors written against disassembly would be needed for every architecture. Findings without a reason and a degree of certainty cannot be triaged.

## Decision

- **Analysis.** The crate `bunkai-vuln` analyzes the optimized LLVM IR of each function (ADR-0005), not the disassembly or the pseudo-C.
  - Each check implements the `Detector` trait, and a `Scanner` runs them over the functions in parallel.
  - The lifted IR keeps library calls as calls (`nobuiltin`), so that `opt` does not turn them into intrinsics.
- **Findings.** Every finding carries:
  - a rule, a CWE, a severity, and a confidence from 0 to 1;
  - its location;
  - its evidence: the instruction, and the path the value took to get there.
- **Low confidence.** Low-confidence findings are kept and filtered by a threshold, not dropped.
- **Outputs.** The results are offered as text, JSON and SARIF, through the CLI (`bunkai vuln`), the API (`/api/vulns`), MCP (`vulns`), and the GUI's tab.
- **Measurement.** The detectors are measured on a suite laid out as NIST Juliet, with `bunkai vuln-eval` (`samples/vuln_eval`). A detector change must not lower any CWE's detection rate or raise its false alarms.

Rejected alternatives:

- **Patterns on the disassembly.** There would be one set per architecture, and stack slots are not visible as objects.
- **Patterns on the pseudo-C.** The text loses information the IR still has, and it changes whenever the printer does.
- **Source analyzers such as the Clang Static Analyzer.** They need source code.

## Consequences

- One set of detectors covers every architecture the lifter supports, and its findings can be explained and triaged.
- Scanning needs LLVM's `opt`, and lifts every function, which takes time on large binaries.
- Precision is bounded by the lifter. Calls are lifted with all argument registers, so stale register values can look like arguments.
- The numbers are measured on the small suite in the repository, not yet on the real Juliet suite.
