# ADR-0015: Identify library code by masked code hashes, and keep library knowledge in a text catalog

- Status: Accepted
- Date: 2026-12-12

## Context

Statically linked and stripped binaries contain thousands of library functions without names.
The decompiler also needs the prototypes of library functions to type arguments and results.

## Decision

- **Identifying functions.** Library functions are recognized by a FLIRT-like method:
  - The bytes that the linker fills in are masked, and the rest of the function's code is hashed and looked up (`signature.rs`).
  - `bunkai sigs` builds signatures from binaries that still have their names.
- **Library knowledge.** The knowledge of each library lives in a catalog of text files in `crates/bunkai-decomp/catalog/`.
  - The first content is prototypes (`catalog/protos/*.txt`), each library with a name, a description and its target OSes.
  - Signatures for the major libc versions are to go under `catalog/sigs/`.

Rejected alternatives:

- **IDA's FLIRT `.sig` files.** The format is proprietary, and so are the signature sets.
- **Similarity matching (fuzzy hashes, graph comparison) first.** It is slower and less certain. It can be added for partial matches later.
- **Prototypes in Rust code.** Adding a library would mean editing code instead of data.

## Consequences

- In one test, a binary statically linked with the same libc got names for 849 of its 1,094 stripped functions, and 827 matched the original names. Most of the others were aliases of the same code.
- Exact hashes miss functions that differ slightly between library versions.
- The catalog has to be filled in for each library and each version.
