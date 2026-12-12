# ADR-0017: Release with release-please and Conventional Commits

- Status: Accepted
- Date: 2026-12-12

## Context

Bunkai ships as one application made of many crates. The version and the changelog should follow from the merged changes without manual bookkeeping.

## Decision

- **Commit messages.** Commit messages and PR titles follow Conventional Commits: `<type>(<scope>): <summary>`, with `!` for breaking changes. The scope is a crate name or `app`.
- **release-please.** release-please (`release-please.yml`) opens the release PR and updates the version and the changelog. Merging that PR tags `v*`, and the tag starts the release builds.
- **One version.** All crates share one version (release type `simple`).
  - Internal dependencies carry `# x-release-please-version`.
  - Every `Cargo.toml` that has such a dependency is listed under `extra-files` in `release-please-config.json`.
- **Version numbers.** Version numbers are never edited by hand.

Rejected alternatives:

- **Manual versions and changelogs.** They get forgotten or go wrong.
- **A version per crate.** The crates are not published separately. They are released together as one application.

## Consequences

- Releases need no manual steps beyond merging the release PR.
- Every commit message has to follow the convention.
- A new internal crate has to be added to `extra-files`.
