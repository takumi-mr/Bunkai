# ADR-0068: Open source trees as a second kind of target

- Status: Proposed
- Date: 2026-12-24

## Context

ADR-0029 added a vulnerability scan for script sources and left open how the API, MCP and the GUI offer it, and how a source appears in a project (ADR-0010).
Today only `bunkai vuln <path>` reaches the scan. `Service`, which the API, MCP and the GUI share, holds one open program, and all of its operations assume a loaded `Binary`.
Findings already carry a source span, but nothing can show the line it points at.

## Decision

- **One open target of two kinds.** `Service` holds either a program or a *source tree*: the script files and dependency manifests that the scan reads. Opening one closes the other.
  - `open_path` opens a source tree for a script file or a directory. A directory that holds a Bunkai project is opened as the project, as before.
  - Operations that need a program (functions, disassembly, hex and so on) answer with an error that says a source tree is open.
- **Snapshot.** The tree is read into memory, and both the scan and the display use that text, so a finding always points at the line it was found on.
  - A scan of a tree on disk reads the files again first and replaces the snapshot. The snapshot has a revision, which the report and the file texts carry, so that a client can tell that its text is out of date.
- **API.** New routes tell which kind of target is open, list the files of the tree, and return the text of one file. `/api/vulns` and `/api/vulns/sarif` stay, and run the rules that fit the open target. Naming a function with `target` is an error for a source tree, as in the CLI.
- **Only files of the snapshot are readable.** The text route takes a path relative to the root of the tree and looks it up in the snapshot. It never opens a path from the request.
- **MCP.** `open` and `vulns` accept source trees, and one new read-only tool returns a range of lines of a file. The text goes to the model of the client, so the documentation says that sources and manifests may contain secrets.
- **GUI.** With a source tree open, the left side lists the files and the center shows one of them read-only. Selecting a finding opens its file at its line. Views that need a program are hidden.
- **Browser.** An upload accepts a single script file. Directories are for the desktop app, MCP and the CLI.
- **Projects.** A new role `source` marks an entry that is a whole tree. The project refers to the tree where it is and does not copy it, unlike a binary. Removing the entry never deletes the sources, and `replace` does not apply to it.

Rejected:

- **Scanning a path without opening it** (`/api/vulns?path=`). It is the smallest change, but there is no snapshot to show, so the GUI could not open the line of a finding, and any request could name a path to read.
- **Loading a source as a `Binary`.** ADR-0029 rejected it: every address-based view would have to skip it.
- **A program and a source tree open at the same time.** `/api/vulns` and every view would need to say which one they mean, and nothing connects the two yet.
- **Copying the tree into the project.** The copy goes stale while the author edits the code, and trees hold virtual environments and other large directories that do not belong in a project.
- **Uploading an archive of a tree.** It needs limits on paths and on expansion. It can be added later without changing this decision.

## Consequences

- The scan of ADR-0029 is available in every interface, with the code next to the finding.
- Code that assumes a program is open has to handle the second kind. Clients of the API must ask which kind is open before they call the program routes.
- A project that refers to a tree breaks when the tree is moved, and does not carry the sources to another machine.
- Projects with a `source` entry do not open in older versions of Bunkai, which reject the unknown role. Existing projects keep loading.
- The snapshot stays in memory while the tree is open, bounded per file by the limit of the scan, but not in total.
- Comments and "false positive" marks on sources are left out: line numbers move with every edit, so they need a way to be anchored, which is a separate decision.
- The layers of ADR-0061 are not files of the tree. How the display shows them is decided when that ADR is implemented.
