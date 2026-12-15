# ADR-0037: Compose analysis as typed stages, with the route chosen by the language

- Status: Accepted
- Date: 2026-12-15

## Context

ADR-0004 gave the engine a pipeline of passes: each `AnalysisPass` declares the artifacts it `requires` and `provides` by name, and the registry orders them.
That pipeline covers loading and the first analyses (functions, xrefs, labels), up to `Program`.

The later stages are not part of it.
`bunkai-service` chains them by hand, once per language family:

- native code: bytes → `Program` → LLVM IR (ADR-0005) → AST (ADR-0007) → C-like source;
- Java and WebAssembly: `Program` → AST → source, with no LLVM;
- script sources (ADR-0029): source → analysis IR (ADR-0028) → findings;
- vulnerability detectors (ADR-0014, ADR-0028): some run on LLVM IR, some on the analysis IR.

This has three costs:

- A new language or a new consumer means another hand-written chain in the service, and each chain decides for itself what to cache (ADR-0023) and what to report when a stage fails.
- The stages cannot be recombined. Scanning the decompiled output of a binary, or scanning a script, runs the same detectors, but the route to them is written twice.
- Several inputs do not fit the name-only artifacts. A detector may want the recovered source for its text, the AST for its structure, and the IR for its machine view, and it should still work with only some of them, as a script has only a source.

The goal is to describe each route as stages that are connected by what they take and what they give, and to let the language profile (ADR-0008) pick the route.

## Decision

- **Typed artifacts.** An artifact kind is a name with a Rust type.
  The kinds are `Bytes`, `Program`, `LlvmIr`, `Ast`, `Source`, `AnalysisIr` and `Findings`.
  The kinds of ADR-0004 (functions, xrefs, labels) stay as they are, and are provided by `Program`.
  A kind is produced for the whole program or for one function; a stage says which.
- **Stages.** A stage is a pass with typed inputs and outputs, in the shape of ADR-0004. It declares:
  - `inputs`: a list of requirements, where a requirement is one kind (`Ast`) or a choice of kinds (`Ast | LlvmIr`);
  - `optional`: kinds that it uses when they are available and works without (`Source` for a detector that can also read the IR);
  - `outputs`: the kinds it provides.
- **Several inputs.** A stage with several `inputs` runs when all of them are available, and the stage with a choice runs when any one is. This lets a detector take "the source, and the AST or the IR".
  Which one of a choice was available is given to the stage, so that it can say in its findings what it looked at.
- **Provenance.** A `Source` records where it came from: `Original` (a file the user gave) or `Recovered` (made by decompilation, and so incomplete).
  A recovered source keeps the map between its lines and the machine addresses that the decompiler already makes (ADR-0006).
  A finding on a recovered source points to both the line and the address, and its confidence is lowered by the provenance. It is not dropped.
- **Routes from the profile.** The language profile gives the goal and the starting kind. The registry finds the stages in between, as it does for passes:
  - native: `Bytes` → `Program` → `LlvmIr` → `Ast` → `Source` → `Findings`;
  - Java, WebAssembly: `Bytes` → `Program` → `Ast` → `Source` → `Findings`;
  - script: `Source` (original) → `AnalysisIr` → `Findings`.
  When a goal can be reached in more than one way, the profile names the route. The registry does not search for the best one.
- **One registry.** Stages join the registry of ADR-0004. A stage is either a Rust pass or, later, a plugin of ADR-0035. The caching of ADR-0023 keys each artifact by its inputs.
- **Migration.** The existing chains move onto stages one route at a time, and the output of each route stays identical.
  The native route goes first, as the one with the most stages; Java, WebAssembly and scripts follow.

Rejected alternatives:

- **Keep the chains in the service.** It is the smallest change, but each new language or consumer adds another chain, and the routes cannot be shared.
- **A general dataflow or workflow engine as a dependency.** The graph is small and has a static shape; the weight of an engine does not pay off, and ADR-0004 already has the ordering and the by-need execution.
- **Only widen the names of ADR-0004 and keep untyped artifacts.** Stages would have to check at run time that an artifact is what they expect, and a mismatch would show up as a failure in the middle of a run instead of at registration.
- **One IR for every stage.** ADR-0007 and ADR-0028 chose a separate AST and analysis IR on purpose; a single representation would give up that choice.

## Consequences

- A new language needs a profile and its stages, not a new chain, and a detector written against `Source` works on a script and on a decompiled binary.
- A route shows which stages ran and which were skipped. This makes timing (`--profile`) and failures report per stage.
- Choosing among inputs and optional inputs makes a stage depend on what is available, so a stage has to be tested with each combination that it accepts.
- Findings on recovered source need care: line numbers in a recovered source change when the decompiler changes, so findings are kept with the address.
- Open points, to settle before the first implementation PR:
  - how fine the per-function artifacts are, as against caching the whole program;
  - whether a stage reports a partial result (some functions failed) as an artifact or as a failure;
  - the way a user names a route from the CLI and the API, if the profile's choice is not what they want.
- The first implementation is `bunkai_core::stage` (artifact kinds, stages, routes) and the native route of `bunkai-service` (`lift` → `structure` → `print`, kinds `llvm-ir`, `ast` and `source`).
  The engine is generic over the request context, so that it does not depend on the crates that define the artifact types, and it keeps the error of a failing stage as the stage gave it (the stage is recorded in the store), so that moving a route changes no message.
  The decompiled output of the samples and of the dumped functions was identical before and after the move.
- The kinds `Bytes`, `Program`, `AnalysisIr` and `Findings`, the Java, WebAssembly and script routes, the provenance of a `Source`, and the stages that scan for vulnerabilities are not moved yet. They are listed in `TODO.md`.
