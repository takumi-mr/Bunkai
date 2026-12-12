# ADR-0003: One HTTP API, described by OpenAPI, for both hosts of the UI

- Status: Accepted
- Date: 2026-12-12

## Context

The desktop app and the browser version run the same UI (ADR-0002). If each host had its own backend calls, such as Tauri commands for one and HTTP for the other, the two would drift apart, and the UI's types would be written by hand.

## Decision

- The crate `bunkai-api` holds the HTTP API: an axum router, documented with utoipa.
  - The browser version serves it over TCP (`bunkai serve`).
  - The desktop app answers the same router in process, through the `bunkai:` URL scheme, without opening a network port.
- The OpenAPI document `app/openapi.json` is generated from the Rust code by `task api`, and the tests check that it is up to date.
- The UI's types (`app/src/schema.d.ts`) are generated from that document with openapi-typescript. The UI calls the API through openapi-fetch.
- The generator lives in `tools/openapi`, apart from `app/`, because it needs the TypeScript 5 compiler API, while `app/` uses TypeScript 7.
- The API's responses, error messages included, are in English (ADR-0018).

Rejected alternatives:

- **Tauri commands for the desktop app and HTTP for the browser.** That means two code paths for every feature.
- **TypeScript types written by hand.** They go stale without anyone noticing.
- **gRPC or a WebSocket protocol.** They need extra tooling in both the browser and Tauri, for request-response calls that HTTP handles well.

## Consequences

- One contract serves both hosts, and the client is typed.
- Every API change needs `task api`.
- openapi-typescript went into maintenance mode in September 2026, so the generator has to be replaced by one that runs on TypeScript 7. TODO.md tracks this.
