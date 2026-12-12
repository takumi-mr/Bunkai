# ADR-0010: Keep annotations in a sidecar JSON file, and projects as directories

- Status: Accepted
- Date: 2026-12-12

## Context

The user's work has to persist without touching the analyzed file. That work includes:

- names, comments, struct definitions and variable names;
- AI suggestions;
- language and type settings.

The GUI, the CLI (`bunkai label`) and agents over MCP all write this work, and it should be easy to share.
Analyzing a program together with its libraries and debug files needs a place that holds several files.

## Decision

- **Sidecar file.** Annotations of a single file are saved automatically as JSON in `<file>.bunkai.json`, next to it.
  - The analyzed file is never modified.
  - The annotations can be exported and imported.
  - Sidecar files are local state and are not committed to this repository.
- **Projects.** A project is a directory (`bunkai project new work.bunkai`). It holds:
  - the files, each with a role: executable, library or debug;
  - per-file annotations;
  - a cached summary of the analysis.
- **Files opened through a project.** Their annotations are stored inside the project. A file's existing sidecar is taken over when the file is added.
- **Compatibility.** The sidecar's JSON is a data format, so existing files must keep loading.

Rejected alternatives:

- **A single binary database, as Ghidra and IDA use.** It cannot be read or diffed by hand, and it ties every tool to one storage engine before caching full analysis results is even needed.
- **Writing annotations into the binary.** The analyzed file must stay unchanged.

## Consequences

- Any tool can read and write annotations, and the GUI shows what an agent wrote.
- Full analysis results (functions, CFGs, xrefs) are not cached yet, so every open analyzes the file again.
- Changes to the sidecar's format need a migration.
