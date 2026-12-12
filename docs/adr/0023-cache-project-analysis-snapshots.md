# ADR-0023: Cache project analysis snapshots

- Status: Accepted
- Date: 2026-12-13

## Context

A project ([ADR-0010](0010-annotations-in-a-sidecar-file-and-projects-as-directories.md)) cached only a summary of each file (`cache/<id>.json`). Opening a file still ran the whole pass pipeline, which takes seconds for large binaries and is repeated on every open even though the binary, its load options and the analyzer have not changed.

## Decision

Store the output of the built-in passes of each project file in `cache/<id>.analysis.msgpack`, and restore it on open instead of analysing again.

- **Contents.** `bunkai-core` exposes `AnalysisSnapshot`: functions (with their CFGs and instructions), xrefs in both directions, labels and the instruction-to-function index. It borrows from `Program` when written, so the CFGs are not cloned. The service also stores the binary's final symbol list, because signature identification adds symbols after loading. Everything else (the loader image, strings, on-demand artifacts) is rebuilt on open from the binary, which is loaded anyway.
- **Validity.** The file starts with a key: a cache format number, the analyzer version, the SHA-256 of the binary and its raw load options. It ends with a SHA-256 of all bytes before it. A snapshot whose key differs or whose checksum fails is ignored, and the file is analysed and the snapshot rewritten. The format number is bumped when a serialized type changes, which the analyzer version alone does not catch in development builds.
- **Encoding.** MessagePack (`rmp-serde`) with named fields. It reuses the existing `serde` derives, is compact for instruction bytes and addresses, and keeps maps with integer keys. JSON was rejected because instruction bytes and integer-keyed maps make it larger and slower to parse. bincode and similar positional formats were rejected because fields marked `#[serde(default)]` would silently break old files instead of being read or rejected.
- **Writing.** Cache files are written to a temporary file in the cache directory and renamed into place (`tempfile`), so a reader never sees a partial file and a link placed at the target is replaced, not followed. The cache directory must resolve to `cache/` inside the project.
- **Failure.** Opening a project never fails because of the cache: when the cache directory cannot be used (read-only filesystem, not a directory), the file is analysed without it. `bunkai project analyze`, whose purpose is to fill the cache, reports the error.

A database (SQLite) was rejected: the project is a directory of plain files by ADR-0010, and the snapshot is always read and written as a whole.

## Consequences

- Reopening a project file skips the pass pipeline; it still hashes and loads the binary.
- Two dependencies are added to `bunkai-service`: `rmp-serde` and `tempfile`.
- Snapshots grow with the number of decoded instructions and are not removed when a file leaves the project.
- Results of passes outside the built-in pipeline are not cached. Adding a field to `Program` that a pass fills requires adding it to `AnalysisSnapshot` and bumping the format number.
