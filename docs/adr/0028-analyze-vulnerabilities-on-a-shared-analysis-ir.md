# ADR-0028: Analyze vulnerabilities on a shared analysis IR, with control flow, calls and scopes

- Status: Proposed
- Date: 2026-12-14

## Context

The detectors of ADR-0014 look at one function of lifted LLVM IR at a time.
A value is traced back only to the function's parameters, and the only control flow used is a reachability check in the use-after-free detector.
Injections, unsafe deserialization and most taint problems need the data flow across functions: a control-flow graph with dominators, a call graph, and summaries of what each function does with its arguments.

Users also want to analyze script sources, starting with Python (ADR-0029), with the same kind of findings.
A second language makes the analysis engine worth sharing, instead of writing each check once per language.

## Decision

- **The crate.** A new crate, `bunkai-flow`, holds the analysis that does not depend on a language:
  - a small analysis IR: functions, basic blocks, and three-address statements (assignment, call, field and index reads and writes, branch, return), with a symbol table whose entries carry their scope;
  - the control-flow graph of each function, with dominators, post-dominators and loops;
  - a monotone data-flow framework over a worklist;
  - a call graph, with a confidence on each edge that was resolved indirectly;
  - function summaries, computed bottom-up over the strongly connected components of the call graph (argument to return value, argument to sink, argument freed);
  - taint analysis from sources to sinks through sanitizers, using those summaries.
- **Front ends.** Each language lowers to the analysis IR in its own crate or module. Python comes first (ADR-0029). Lifted LLVM IR and Java bytecode come later.
- **Rules.** Taint rules are written once against the analysis IR. The sources, sinks, sanitizers and summaries of library functions are kept per language in a text catalog, as the library knowledge of ADR-0015 is.
- **What stays on LLVM IR.** Detectors that need the machine view (the stack frame layout, allocation sizes) keep running on the lifted LLVM IR as in ADR-0014.
- **Findings.** Findings keep the shape of ADR-0014: a rule, a CWE, a confidence, a location, and the path of the value as trace steps. Unresolved calls and dynamic features lower the confidence instead of dropping the finding.

Rejected alternatives:

- **A generic engine over a trait that each representation implements**, as the shared data-flow library of CodeQL does. Native code would not need lowering, but every transfer function would be generic over the representation, and a script front end would still need an IR of its own to lower its syntax into.
- **Analyzing the syntax tree only.** Patterns on the tree cannot follow a value through assignments, branches and calls.
- **A code property graph with a query language**, as in Joern. It would add a graph store and a query engine to maintain, for checks that the data-flow framework can express directly.

## Consequences

- One taint engine serves Python now and native and Java code later, and its findings explain the path of the value.
- Native code will need a lowering from LLVM IR to the analysis IR, which can lose information. The memory detectors avoid that by staying on LLVM IR.
- Call graphs of dynamic languages are incomplete. Precision depends on how much of the program the front end can resolve.
- The design of the IR is first tested on Python alone. It must be checked again when the native lowering is added.
