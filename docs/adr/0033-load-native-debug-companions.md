# ADR-0033: Match native debug companions before binary analysis

- Status: Accepted
- Date: 2026-12-14

## Context

Stripping separates compiler metadata from the image. A companion can restore names needed during discovery and decompilation. Metadata from another build can put names and source locations at unrelated addresses. Project snapshots already capture the output of discovery and must be invalidated when a companion changes.

## Decision

Load embedded DWARF with the existing gimli reader. Use flate2 with the existing zlib-rs backend for zlib-compressed ELF debug sections and ruzstd for zstd sections. Use the pdb crate to read native PDB streams and map CodeView section offsets to image addresses. Maintain the DWARF type tables separately for each debug input because DIE offsets are local to the input.

Load explicitly registered project companions before discovery. Verify ELF build IDs or the GNU debuglink checksum, Mach-O UUIDs, and PE CodeView GUID and age. Include the ordered hashes of companion contents in the project cache key.

We considered searching the paths recorded in binaries and querying symbol servers. Requiring a registered companion keeps project analysis independent of paths and network services on the build machine.

## Consequences

When a companion changes, function discovery runs again before a fresh snapshot is written. Existing snapshots are rebuilt because their key has changed. PDB metadata depends on the records present in the supplied file. The initial stack-slot mapping covers AMD64 locals with stable frame-relative DWARF locations.
