# ADR-0048: Keep the native libraries of an APK as files of a project

- Status: Accepted
- Date: 2026-12-16

## Context

An APK holds a DEX file and native libraries per ABI. Bunkai opened it as one in-memory package and switched between its parts (`/api/package/select`), so what a user named or commented in a `.so` was never saved, and the project's analysis cache and linking could not be used for it. Extracting the libraries by hand into the project works but loses the link to the APK.

## Decision

A project file entry (`bunkai-project.json`) gets an optional `member`: the name of a file inside the archive that `path` names. `project add` (and the workspace's add) of an APK registers the APK itself and one `binary` entry per native library, with the id `<apk id>!<member with / as _>`. The member is extracted whenever it is read (to hash it, to load it), so the project holds one copy of the archive only. Annotations, the analysis snapshot and the summary are per entry id as before.

The package view stays: when the open file is an APK or one of its libraries, `/api/package/select` opens the matching project entry, so switching parts keeps the annotations. Without a project it works as before.

The manifest `version` stays 1: the field is optional and an older reader would only see entries that it cannot analyse. Rejected: extracting the libraries into the project directory (a second copy that goes stale when the APK is replaced), and a new `Role` for archive members (the role is about what a file is, not where it lives).

## Consequences

- Names and comments made in a native library of an APK are saved with the project.
- Replacing the APK re-analyses its libraries (their hash changes) but does not add or drop entries for libraries that appeared or went away; the libraries of one APK are not linked to each other (they have the role `binary`, and only `library` entries are searched).
- Removing the APK removes its libraries; a library can be removed alone.
- Only native libraries become entries; DEX files are analysed with the APK as a whole.
