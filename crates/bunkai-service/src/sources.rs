//! A tree of script sources as the open target (ADR-0068).
//!
//! The text is a snapshot: the scan and the display use the same one, so a finding points
//! at the line it was found on. Only what the snapshot holds can be read.

use crate::types::{SourceEntry, SourceKind, SourceText, SourceTree};
use crate::vuln_route;
use crate::{Error, Result};
use bunkai_vuln::source::{self, SourceFile};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Every snapshot has a number of its own, in every service of the process.
static REVISION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct Sources {
    /// as it was opened: a directory, a file, or the name of an upload
    pub path: String,
    /// where to read the files again; `None` for an upload
    on_disk: Option<PathBuf>,
    /// the files, with paths relative to the root of the tree
    pub files: Arc<Vec<SourceFile>>,
    pub revision: u64,
}

fn has_script(files: &[SourceFile]) -> bool {
    files.iter().any(|f| source::language_of(&f.path).is_some())
}

/// The files under `path`, named relative to it (or to its directory when it is a file).
fn read(path: &Path) -> Result<Vec<SourceFile>> {
    let mut files = vuln_route::read_sources(path).map_err(Error::bad)?;
    let root = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(Path::new(""))
    };
    for f in &mut files {
        let p = Path::new(&f.path);
        // a file named without a directory finds its neighbours in `./`
        let p = p
            .strip_prefix(root)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(p);
        f.path = p
            .components()
            .filter(|c| !matches!(c, std::path::Component::CurDir))
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
    }
    if !has_script(&files) {
        return Err(Error::bad(format!(
            "no source files under {}",
            path.display()
        )));
    }
    Ok(files)
}

impl Sources {
    fn new(path: String, on_disk: Option<PathBuf>, files: Vec<SourceFile>) -> Sources {
        Sources {
            path,
            on_disk,
            files: Arc::new(files),
            revision: REVISION.fetch_add(1, Ordering::SeqCst),
        }
    }

    pub fn open(path: &str) -> Result<Sources> {
        // absolute, so that a scan reads the same files after the process changes directory
        let on_disk = std::path::absolute(path).map_err(|e| Error::bad(format!("{path}: {e}")))?;
        let files = read(&on_disk)?;
        Ok(Sources::new(path.to_string(), Some(on_disk), files))
    }

    /// One script that was sent, not read from disk.
    pub fn from_bytes(name: &str, data: Vec<u8>) -> Result<Sources> {
        if data.len() as u64 > vuln_route::MAX_SOURCE {
            return Err(Error::bad(format!("{name}: the source is too large")));
        }
        let text =
            String::from_utf8(data).map_err(|_| Error::bad(format!("{name}: not UTF-8 text")))?;
        let file = name.rsplit(['/', '\\']).next().unwrap_or(name).to_string();
        let files = vec![SourceFile { path: file, text }];
        Ok(Sources::new(name.to_string(), None, files))
    }

    /// The tree as it is on disk now. A tree that did not change keeps its revision.
    pub fn read_again(&self) -> Result<Sources> {
        let Some(path) = &self.on_disk else {
            return Ok(self.clone());
        };
        let files = read(path)?;
        if files == *self.files {
            return Ok(self.clone());
        }
        Ok(Sources::new(self.path.clone(), self.on_disk.clone(), files))
    }

    /// Whether both are readings of what was opened once.
    pub fn is_same_tree(&self, o: &Sources) -> bool {
        self.path == o.path && self.on_disk == o.on_disk && self.on_disk.is_some()
            || self.revision == o.revision
    }

    pub fn tree(&self) -> SourceTree {
        SourceTree {
            path: self.path.clone(),
            revision: self.revision,
            files: self
                .files
                .iter()
                .map(|f| SourceEntry {
                    path: f.path.clone(),
                    kind: if source::is_manifest(&f.path) {
                        SourceKind::Manifest
                    } else {
                        SourceKind::Script
                    },
                    lines: f.text.lines().count(),
                })
                .collect(),
        }
    }

    /// The text of a file of the snapshot; the path is compared, never opened.
    pub fn text(&self, path: &str) -> Result<SourceText> {
        let f = self
            .files
            .iter()
            .find(|f| f.path == path)
            .ok_or_else(|| Error::not_found(format!("no file {path} in the source tree")))?;
        Ok(SourceText {
            path: f.path.clone(),
            revision: self.revision,
            text: f.text.clone(),
        })
    }
}
