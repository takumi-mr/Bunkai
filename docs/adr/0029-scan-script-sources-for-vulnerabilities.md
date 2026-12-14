# ADR-0029: Scan script sources and their dependency manifests for vulnerabilities, starting with Python

- Status: Proposed
- Date: 2026-12-14

## Context

Bunkai analyzes binaries. Users also meet script sources, for example the server code of CTF challenges, and want the same kind of findings for them.
Every target so far is loaded as a `Binary`, and every finding is located by a machine or bytecode address.

## Decision

- **Scope.** The first language is Python, read from source: a `.py` file or a directory of them. Compiled bytecode (`.pyc`) and Python bundled into executables (for example by PyInstaller) are out of scope.
- **Dependencies.** The scan reads the dependency manifests in the tree: `requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, and the `pip install` lines of a `Dockerfile`. It records each package and its pinned or bounded version.
  - The packages select the sources of the catalog (ADR-0028), for example the request objects of Flask or Django.
  - A catalog entry can carry a version condition, so a call is treated as a sink only for the versions where it is unsafe (for example `yaml.load` without a loader in PyYAML before 5.4). When the version is unknown, the entry applies with a lower confidence.
  - The code of installed libraries is not analyzed. Library functions are modeled by the summaries in the catalog. Code shipped inside the tree, such as a vendored or patched module, is analyzed like the rest of the tree.
  - Matching packages against databases of known vulnerabilities is not part of this decision. Where that data comes from, and whether it may be queried over the network, is left to a later ADR.
- **The target.** A source target is a tree of files, not a `Binary`. It does not go through the binary loaders or the `Program` model, which are built around sections, addresses and instructions.
  - The front end parses the files (ADR-0030), resolves scopes (local, enclosing, global, built-in; `global` and `nonlocal`; imports and their aliases), and lowers the functions to the analysis IR (ADR-0028).
  - Calls are resolved through imports inside the tree and through the class hierarchy. Calls that stay unresolved, `getattr`, `eval` and dynamic imports lower the confidence.
  - Checks that need only the syntax, such as a hard-coded secret, run on the syntax tree.
- **Locations.** A finding and each of its trace steps can carry a source span (file, line, column). Findings from a source have a span and no address, so the address of a location becomes optional. SARIF uses the span as the region of the artifact.
- **Interfaces.** The CLI comes first: `bunkai vuln <path>` scans a source when the path is a `.py` file or a directory. MCP, the API and the GUI follow.
- **Measurement.** A suite in the layout of ADR-0014 (`bad` and `good` functions, the CWE in the file name) measures the Python rules, without a build step.

Rejected alternatives:

- **Loading a source as a `Binary`** with a pseudo format. Every address-based view (disassembly, sections, the emulator) would have to skip it.
- **Starting with `.pyc` or bundled executables.** Extraction and the version-specific bytecode come before any analysis, and sources cover the first use.
- **Starting with native code across functions.** The lifted code is an incomplete picture of the program, and the analysis IR is easier to get right on a language whose source is complete.
- **Analyzing the installed dependencies.** Frameworks such as Django are far larger than the code under review, and their dynamic calls would lower the precision of the whole scan. Summaries in the catalog cover the calls that matter for taint.
- **Ignoring the manifests.** Without them the scan cannot tell which framework supplies the input, nor whether a pinned old version makes a call unsafe, which CTF challenges often rely on.

## Consequences

- Python sources get taint findings with the path of the value, in the same report formats as binaries.
- Findings depend on the declared versions. A manifest that is missing, loose or out of date can hide a finding or report one that does not apply.
- The catalog grows with version conditions, which must be kept accurate as libraries change.
- The optional address is a breaking change of the findings schema. The API types and the frontend must change with it.
- A source project is a new kind of workspace entry. How it appears in the GUI and in projects (ADR-0010) is left to decide.
- Bytecode and bundled Python stay unsupported. Flaws inside the dependencies themselves are found only by a later check against known vulnerabilities.
