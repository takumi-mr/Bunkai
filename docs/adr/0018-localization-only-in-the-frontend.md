# ADR-0018: Localize only in the frontend, and keep the API, CLI and MCP in English

- Status: Accepted
- Date: 2026-12-12

## Context

The GUI is offered in Japanese and English. The same engine also answers the CLI, the MCP server and HTTP clients, and agents parse those answers.

## Decision

- **GUI.** The GUI is localized with i18next. Every UI string lives in `app/src/i18n/en.ts` and `app/src/i18n/ja.ts`, never in components. The initial language follows the browser or the OS.
- **API, CLI and MCP.** API responses, error messages included, are in English. So are the CLI output and the MCP output.
  - The API takes no language parameter and returns no translations.
- **Code.** Disassembly and pseudo-C are in English.

Rejected alternatives:

- **Translate on the server.** The API's output would depend on a locale. Agents and scripts would get mixed languages. Every backend message would need two translations.

## Consequences

- The backend has one language, and adding a UI language touches only `app/src/i18n/`.
- Error messages from the API appear in English in a Japanese UI, unless the UI maps them to its own strings.
