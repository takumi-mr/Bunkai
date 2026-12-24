# ADR-0070: Keep the contents of native memory by byte offset, and share the global data

- Status: Accepted
- Date: 2026-12-24

## Context

ADR-0069 gave a variable to each piece of memory that a function can tell apart, and left two gaps.
A struct was one piece: input in `s->name` also reached a command built from `s->mode`.
Global variables were not followed between functions, so a buffer that one function fills and another one passes to `system` stayed unknown.

Both need the engine to know where in a memory something is.

## Decision

- **A memory holds ranges.** The contents of a memory variable are a list of byte ranges with the labels of each (`Contents` in `bunkai-flow`). Loads, stores and the arguments of calls name a range. What a summary says about a parameter has offsets too, and the caller moves them to where its own object begins.
- **Global data is one memory, with the address as the offset.** A function that reads it gets the label "what is at this address". Each function records what it writes there. Only when a finding is judged are the two put together, whatever the order of the calls.
- **Doubt keeps the confidence as it is.** An address that is stored in the data or handed to unknown code may be written by anyone, and so may a global that no known function writes. Such a value is unknown, not harmless.
- **What is told apart is bounded.** A value that may come from more than 8 places of one memory comes from "somewhere in it". A function that calls itself with `p + 8` writes on to the end of the object. In a recursive group, summaries only grow. Without these rules, recursive groups were solved until the limit of 32 rounds was reached, and what they gave depended on that limit.

Rejected alternatives:

- **One variable for each field and each global.** It needs no change of the engine, but the pieces must be known before the function is lowered, and they differ between a caller and its callee.
- **Following global data in the order of the calls.** It would tell a value that was replaced from one that was not. Every function that calls another would then carry the state of all globals, and the order is not known for callbacks and threads.
- **No bound on the number of places.** On `/bin/bash`, single values came from more than 80 globals. That raised 23 findings to 0.85 and 0.9 because one of these globals had once held input, which says nothing about the value.

## Consequences

- On `samples/vuln_eval` (38 cases, `-O0`), command injections at confidence 0.9 are 13 of 13, and format strings 6 of 6, without a false alarm. With the engine of ADR-0069 they were 10 of 13 with 2 false alarms, and 5 of 6.
- The analysis costs more. Against ADR-0069 on the same machine, a scan of `/bin/bash` took 25 to 28 seconds instead of about 23, with 390 MB instead of 290 MB. `python3.12` (8,409 functions) took 13 to 33 seconds more, on top of 77 to 105 seconds, and 1.6 GB instead of 0.9 GB. The engine runs on one thread; solving independent functions in parallel is left to do.
- Of 80 findings on these two programs, two lost a confidence of 0.85 because the way from the input is no longer seen; no confidence went up.
- Global data is judged without order: a buffer that held input once counts as input, even after it was replaced by a constant.
- Fields behind a pointer that was itself read from memory (`list->next->name`) are still one unknown piece.
- Lengths are still not followed.
