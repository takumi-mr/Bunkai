//! The desktop app's own settings: what belongs to the person using the app and not to
//! any analysed file. They live in one JSON file in the user's configuration directory.
//!
//! A file that is missing or cannot be read gives the defaults, and a write goes through
//! a temporary file, so a crash never leaves half a file behind.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The settings file's name inside the configuration directory.
pub const FILE_NAME: &str = "settings.json";
/// How many recently opened workspaces are kept unless the settings say otherwise.
pub const DEFAULT_RECENT_LIMIT: usize = 8;
/// The most workspaces `recent_limit` can ask to keep.
pub const MAX_RECENT_LIMIT: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct Settings {
    /// Workspace directories, the one opened last first.
    pub recent_workspaces: Vec<String>,
    /// How many of them are kept.
    pub recent_limit: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            recent_workspaces: Vec::new(),
            recent_limit: DEFAULT_RECENT_LIMIT,
        }
    }
}

impl Settings {
    /// Make the values usable: a limit in range, no repeated or empty paths, and no more
    /// paths than the limit.
    pub fn normalized(mut self) -> Settings {
        self.recent_limit = self.recent_limit.min(MAX_RECENT_LIMIT);
        let mut seen = std::collections::HashSet::new();
        self.recent_workspaces
            .retain(|p| !p.trim().is_empty() && seen.insert(p.clone()));
        self.recent_workspaces.truncate(self.recent_limit);
        self
    }

    /// Put a workspace first in the recent list.
    pub fn remember(&mut self, path: &str) {
        self.recent_workspaces.retain(|p| p != path);
        self.recent_workspaces.insert(0, path.to_string());
        self.recent_workspaces.truncate(self.recent_limit);
    }
}

/// The directory the app keeps its settings in: `BUNKAI_CONFIG_DIR` when set, else the
/// user's configuration directory (`%APPDATA%` on Windows, else `$XDG_CONFIG_HOME` or
/// `~/.config`), followed by `bunkai`.
pub fn default_dir() -> Option<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(dir) = var("BUNKAI_CONFIG_DIR") {
        return Some(PathBuf::from(dir));
    }
    let base = if cfg!(windows) {
        var("APPDATA").map(PathBuf::from)
    } else {
        None
    }
    .or_else(|| var("XDG_CONFIG_HOME").map(PathBuf::from))
    .or_else(|| var("HOME").map(|h| Path::new(&h).join(".config")))?;
    Some(base.join("bunkai"))
}

/// The settings file of the current user.
pub fn default_path() -> Option<PathBuf> {
    default_dir().map(|d| d.join(FILE_NAME))
}

/// Read the settings; a missing or damaged file gives the defaults.
pub fn load(path: &Path) -> Settings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Settings>(&text).ok())
        .unwrap_or_default()
        .normalized()
}

/// Write the settings (normalized) and return what was written.
pub fn save(path: &Path, settings: Settings) -> Result<Settings> {
    let settings = settings.normalized();
    let io = |e: std::io::Error| Error::internal(format!("{}: {e}", path.display()));
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(dir).map_err(io)?;
    let text =
        serde_json::to_string_pretty(&settings).map_err(|e| Error::internal(e.to_string()))?;
    let tmp = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
    std::fs::write(tmp.path(), text).map_err(io)?;
    tmp.persist(path).map_err(|e| io(e.error))?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_damaged_file_gives_the_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        assert_eq!(load(&path), Settings::default());
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(load(&path), Settings::default());
    }

    #[test]
    fn settings_survive_a_round_trip_and_are_normalized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join(FILE_NAME);
        let saved = save(
            &path,
            Settings {
                recent_workspaces: vec!["a".into(), "".into(), "b".into(), "a".into(), "c".into()],
                recent_limit: 2,
            },
        )
        .unwrap();
        assert_eq!(saved.recent_workspaces, ["a", "b"]);
        assert_eq!(load(&path), saved);
    }

    #[test]
    fn remembering_moves_a_workspace_to_the_front_within_the_limit() {
        let mut s = Settings {
            recent_limit: 2,
            ..Settings::default()
        };
        s.remember("a");
        s.remember("b");
        s.remember("a");
        s.remember("c");
        assert_eq!(s.recent_workspaces, ["c", "a"]);
    }

    #[test]
    fn a_file_with_only_some_keys_keeps_the_defaults_of_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, r#"{"recent_workspaces":["x"]}"#).unwrap();
        let s = load(&path);
        assert_eq!(s.recent_workspaces, ["x"]);
        assert_eq!(s.recent_limit, DEFAULT_RECENT_LIMIT);
    }
}
