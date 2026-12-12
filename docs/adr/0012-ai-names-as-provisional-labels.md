# ADR-0012: AI-suggested names are provisional labels, and LLM claims are verified

- Status: Accepted
- Date: 2026-12-12

## Context

Stripped binaries are full of functions like `sub_1189`, and an LLM can often guess a useful name from the code, the strings and the callees.
LLM output can be wrong, and the code is sent to an external API.

## Decision

- **Asking.** `bunkai label` (`bunkai-ai`) asks Claude through the Claude API. It goes over the call graph callee-first, so the names already given help with the callers.
  - The default model is `claude-opus-5-5`.
  - Credentials come from `ant auth login` or `ANTHROPIC_API_KEY`. `ANTHROPIC_BASE_URL` allows a compatible gateway.
- **Storing.** Each result is a provisional name with a confidence and a reason, shown as `name?`.
  - The user accepts or rejects it.
  - It never overwrites a symbol or a name the user gave.
- **Testing.** Tests use mock servers, never the real API. No API key appears in code or tests.
- **Measuring.** Accuracy is measured with `bunkai label --eval`, which hides the symbols and compares the guesses with them.
- **Rewriting code.** The same principle applies to rewriting decompiled code with an LLM, which is planned. An LLM's claim that a rewrite means the same is not trusted. Each rewrite is classed by how well it is checked:
  - annotations, applied mechanically by the tool;
  - transformations of known kinds, verified by the tool;
  - free rewrites, shown only beside the original code.

Rejected alternatives:

- **Write the guessed names as ordinary names.** A wrong guess would be indistinguishable from a checked name.

## Consequences

- AI names never silently replace facts, and users can filter them by confidence.
- Code is sent to an external service. Users have to be told so, and text inside the analyzed binary that is aimed at the LLM has to be ignored. Both are still to do.
