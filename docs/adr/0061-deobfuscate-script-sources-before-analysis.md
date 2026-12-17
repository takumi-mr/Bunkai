# ADR-0061: Deobfuscate script sources before analysis

- Status: Proposed
- Date: 2026-12-17

## Context

The vulnerability scan of script sources (ADR-0029) reads the source as the author wrote it.
Obfuscated or encoded sources hide the code from it: `exec(base64.b64decode("..."))`, strings built from `chr` calls or joined pieces, `zlib`-compressed payloads, names that are assembled at run time.
The scanner sees one opaque call and reports nothing, which is the same silent failure as for a packed binary (ADR-0060).

The obvious fix, running the script to see what it does, is not acceptable: the sources are untrusted, and the scan must not execute them.
Most of these encodings are, however, a fixed pipeline of pure functions applied to constants, so the inner source can be recovered by evaluating those functions and nothing else.

## Decision

Add a **deobfuscation filter** between the source and its lowering to the analysis IR (ADR-0028): `Source → Source`, a stage of ADR-0037.

- **Only pure, bounded evaluation.** The filter folds expressions whose operands are constants and whose operations are on an explicit allow-list:
  - string and bytes operations: concatenation, `join`, slicing, `chr` / `ord`, `bytes.fromhex`, `str.encode` / `decode`, `[::-1]`;
  - decoders: `base64`, `binascii`, `codecs` (`rot_13`, `hex`), `zlib.decompress`, `bz2`, `gzip`, `lzma`;
  - arithmetic and boolean folding on integer constants.
  Nothing outside the list is evaluated, and the filter never calls the interpreter, `eval` or `exec`.
- **Layers are new sources.** When `exec`, `eval` or `compile` receives a value the filter could fold to a string, that string is parsed as a further source (a *layer*), and the filter runs on it too.
  Layers are bounded: depth (default 5), decoded size (a limit on the expansion ratio, against decompression bombs), and the number of folding steps.
- **Provenance and mapping.** A layer is a `Source` with provenance `Deobfuscated { passes, parent }`.
  Findings in a layer carry the layer and are shown with the span of the expression in the parent that produced it, so a result always points at something the user can open.
  The original source is never rewritten.
- **Reported as a verdict.** The scan says which files had layers, which operations were applied, and where evaluation stopped (an operation outside the list, a limit reached). A file with an opaque `exec` that could not be folded gets a low-confidence finding of its own (dynamic code execution of unknown content), so it does not look clean.
- **Language by language.** The first target is Python (ADR-0029); the allow-list and the layer rule are per language, so JavaScript (`atob`, `String.fromCharCode`, `eval`) and shell (`base64 -d | sh`) can follow the same interface when their front ends exist.
- **Switch.** On by default for the scan, since it evaluates only constants; `--no-deobfuscate` turns it off.

Rejected:

- *Run the script in a sandboxed interpreter.* It recovers everything, including what is computed at run time, but it executes untrusted code in the scanner, which the scan must never do; the evaluator above can fail safely.
- *Rewrite the source in place with the folded values.* It makes the output easy to read, but destroys the spans the findings point at (ADR-0029) and hides what the author actually wrote.
- *Handle it in the detection rules (flag any `exec(b64decode(...))`).* That finds the pattern but not what is inside it, so the taint analysis still sees nothing in the payload.
- *Compiled Python (`marshal`, `.pyc` payloads).* The payload is bytecode, not source. It needs a bytecode front end and is left out.

## Consequences

- Layered and encoded scripts are scanned in their real form; a payload hidden in a constant no longer hides the findings.
- Findings gain a layer and a parent span, which the SARIF output and the GUI have to show.
- The allow-list is a security boundary: each added function must be pure and bounded. It starts small and grows only with tests for each entry.
- Dynamic cases remain invisible: a payload fetched from the network, derived from an environment value or built from user input cannot be folded. They are reported as unresolved, not as clean.
- Left for later: other languages, a bytecode front end for `marshal` payloads, name-level deobfuscation (renaming `l1l1l`-style identifiers is a labelling job, not part of this filter), and feeding the layers to the AI-assisted refinement of findings.
