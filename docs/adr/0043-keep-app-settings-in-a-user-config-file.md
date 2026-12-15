# ADR-0043: Keep the app's settings in a file in the user's configuration directory

- Status: Accepted
- Date: 2026-12-15

## Context

The desktop app kept the list of recent workspaces in the webview's `localStorage`. That store belongs to the webview, not to the person: it is lost when the webview's data is cleared, it is not shared with other front ends (the CLI, MCP), and only the UI can read it. Any further setting (how many workspaces to remember, later the pipeline of ADR-0042) would have the same problem. The app also had no screen for its settings.

## Decision

- **One JSON file.** The settings are `settings.json` in the user's configuration directory: `BUNKAI_CONFIG_DIR` if set, else `%APPDATA%\bunkai` on Windows, else `$XDG_CONFIG_HOME/bunkai`, else `~/.config/bunkai`. A missing or damaged file gives the defaults, and a write goes through a temporary file and a rename.
- **Owned by the service, served by the desktop API.** `bunkai_service::settings` reads and writes it. `GET /api/settings` and `PUT /api/settings` are desktop-only routes (like the workspace routes), and `Desktop.settings` names the file; a desktop without it reports the defaults and refuses to save. A server reachable over a network does not offer them.
- **The server records recent workspaces.** Creating or opening a workspace puts it first in `recent_workspaces`; a failure to write the file never stops the workspace from opening. The GUI only reads the list and removes entries from it. A list found in `localStorage` is merged into the file once and then deleted.
- **Settings screen.** A dialog opened from the header holds the display language (still in `localStorage`, because it is needed before any request and also in the browser), the recent workspaces with their limit, and the files of the open workspace, which can be replaced or removed.
- **Files of a workspace.** `POST /api/workspace/remove` deletes a file's entry, the debug files that describe it, its annotations and cached results, and the file itself only when the workspace holds the copy. `POST /api/workspace/replace` puts a new file in the place of a copy the workspace holds; the id, role, load options and annotations stay, and the cached results are rebuilt because the hash changed. A file that the workspace only refers to is never deleted or overwritten.

Rejected: keeping `localStorage` (not the person's, not shared); `tauri-plugin-store` or a settings crate (a dependency and a format owned by the shell, where the CLI and the API could not read it); putting the settings in `bunkai.toml` (that file describes how to analyse, and is edited by hand and kept with a project, while these values change by clicking); a `directories` crate (three environment variables are enough, and macOS uses `~/.config` like Linux).

## Consequences

- The recent list now survives clearing the webview's data and can be read by other front ends later.
- The settings file is read on each request that needs it. It is small, and this keeps a second app instance consistent.
- The language is still stored per webview. Moving it needs the file to be read before the UI starts, which the browser mode cannot do.
- Removing a file deletes the workspace's copy and the annotations on it, so the GUI asks first. There is no undo.
- Replacing a file keeps annotations by address, so a new build can leave names on the wrong addresses; matching them by content is not done.
