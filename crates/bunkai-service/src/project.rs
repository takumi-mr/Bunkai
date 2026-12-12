//! A project groups several related files (an executable, the libraries it
//! loads, debug files) and keeps what is known about them in one directory:
//!
//! ```text
//! <dir>/bunkai-project.json        the file list
//! <dir>/files/<id>/annotations.json  names and comments, per file
//! <dir>/cache/<id>.json            analysis results, rebuilt when stale
//! ```

use crate::{Error, RawOptions, Result, SIDECAR_EXT, analyze_bytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "bunkai-project.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// an executable to analyse
    Binary,
    /// a dynamic library used by a binary
    Library,
    /// debug information (not read yet, only recorded)
    Debug,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// unique within the project; names the per-file directory and cache
    pub id: String,
    /// relative to the project directory, or absolute
    pub path: String,
    pub role: Role,
    /// for debug files: the id of the file they describe
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
    /// load options of a headerless file
    #[serde(default, skip_serializing_if = "RawOptions::is_default")]
    pub raw: RawOptions,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    files: Vec<Entry>,
}

/// What is cached about one file. Only a summary for now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cached {
    /// the cache is stale when any of these three differ
    pub analyzer: String,
    pub sha256: String,
    #[serde(default)]
    pub raw: RawOptions,
    pub format: String,
    pub arch: String,
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
    pub libraries: Vec<String>,
}

#[derive(Debug)]
pub struct Project {
    dir: PathBuf,
    manifest: Manifest,
}

fn io(what: &Path, e: std::io::Error) -> Error {
    Error::internal(format!("{}: {e}", what.display()))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| Error::internal(e.to_string()))?;
    std::fs::write(path, text).map_err(|e| io(path, e))
}

/// Paths next to or inside the project stay relative, so they can move together.
fn stored_path(dir: &Path, file: &Path) -> Result<String> {
    let dir = std::path::absolute(dir).map_err(|e| io(dir, e))?;
    let file = std::path::absolute(file).map_err(|e| io(file, e))?;
    let stored = if let Ok(inside) = file.strip_prefix(&dir) {
        inside.to_path_buf()
    } else if let Some(beside) = dir.parent().and_then(|p| file.strip_prefix(p).ok()) {
        Path::new("..").join(beside)
    } else {
        file
    };
    Ok(stored.to_string_lossy().replace('\\', "/"))
}

impl Project {
    /// The project a path refers to: a project directory or its manifest.
    pub fn find(path: &Path) -> Option<PathBuf> {
        if path.file_name().is_some_and(|n| n == MANIFEST) && path.is_file() {
            return Some(match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            });
        }
        path.join(MANIFEST).is_file().then(|| path.to_path_buf())
    }

    pub fn create(dir: &Path) -> Result<Project> {
        let manifest_path = dir.join(MANIFEST);
        if manifest_path.exists() {
            return Err(Error::bad(format!(
                "{} already exists",
                manifest_path.display()
            )));
        }
        let project = Project {
            dir: dir.to_path_buf(),
            manifest: Manifest {
                version: VERSION,
                files: vec![],
            },
        };
        project.save()?;
        Ok(project)
    }

    pub fn open(path: &Path) -> Result<Project> {
        let dir = Project::find(path)
            .ok_or_else(|| Error::not_found(format!("no project at {}", path.display())))?;
        let manifest_path = dir.join(MANIFEST);
        let text = std::fs::read_to_string(&manifest_path).map_err(|e| io(&manifest_path, e))?;
        let manifest: Manifest = serde_json::from_str(&text)
            .map_err(|e| Error::bad(format!("{}: {e}", manifest_path.display())))?;
        if manifest.version != VERSION {
            return Err(Error::bad(format!(
                "unsupported project version {}",
                manifest.version
            )));
        }
        // ids become file names, and the manifest may come from someone else
        if let Some(e) = manifest.files.iter().find(|e| !valid_id(&e.id)) {
            return Err(Error::bad(format!("bad file id '{}'", e.id)));
        }
        Ok(Project { dir, manifest })
    }

    fn save(&self) -> Result<()> {
        write_json(&self.dir.join(MANIFEST), &self.manifest)
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    pub fn files(&self) -> &[Entry] {
        &self.manifest.files
    }

    pub fn entry(&self, id: &str) -> Result<&Entry> {
        self.manifest
            .files
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| Error::not_found(format!("no file '{id}' in the project")))
    }

    /// The file to show when the project itself is opened.
    pub fn main_entry(&self) -> Result<&Entry> {
        self.manifest
            .files
            .iter()
            .find(|e| e.role == Role::Binary)
            .ok_or_else(|| Error::not_found("the project has no binary"))
    }

    /// Where the libraries of the project's binaries are: its library files.
    pub fn libraries(&self) -> crate::link::Libraries {
        crate::link::Libraries::Files(
            self.manifest
                .files
                .iter()
                .filter(|e| e.role == Role::Library)
                .map(|e| self.file_path(e))
                .collect(),
        )
    }

    pub fn file_path(&self, e: &Entry) -> PathBuf {
        // resolve `../` against the parent, so it does not show up in titles
        if let Some(beside) = e.path.strip_prefix("../")
            && let Ok(dir) = std::path::absolute(&self.dir)
            && let Some(parent) = dir.parent()
        {
            return parent.join(beside);
        }
        // `join` keeps an absolute path as it is
        self.dir.join(&e.path)
    }

    pub fn annotations_path(&self, e: &Entry) -> PathBuf {
        self.dir.join("files").join(&e.id).join("annotations.json")
    }

    fn cache_path(&self, e: &Entry) -> PathBuf {
        self.dir.join("cache").join(format!("{}.json", e.id))
    }

    /// Register a file. Annotations made on it before are copied into the project.
    pub fn add(
        &mut self,
        file: &Path,
        role: Role,
        of: Option<&str>,
        raw: RawOptions,
    ) -> Result<&Entry> {
        if !file.is_file() {
            return Err(Error::not_found(format!("no file at {}", file.display())));
        }
        match (role, of) {
            (Role::Debug, Some(of)) => {
                self.entry(of)?;
            }
            (Role::Debug, None) => {
                return Err(Error::bad("a debug file needs the file it describes"));
            }
            (_, Some(_)) => return Err(Error::bad("only debug files describe another file")),
            _ => {}
        }
        raw.to_load_options()?;
        let path = stored_path(&self.dir, file)?;
        if self.manifest.files.iter().any(|e| e.path == path) {
            return Err(Error::bad(format!("{path} is already in the project")));
        }
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::bad("not a file name"))?;
        // compared without case: ids are file names, also on Windows and macOS
        let taken = |id: &str| {
            self.manifest
                .files
                .iter()
                .any(|e| e.id.eq_ignore_ascii_case(id))
        };
        let id = std::iter::once(name.clone())
            .chain((2..).map(|n| format!("{name}-{n}")))
            .find(|id| !taken(id))
            .expect("endless candidates");
        let entry = Entry {
            id,
            path,
            role,
            of: of.map(String::from),
            raw,
        };

        let sidecar = PathBuf::from(format!("{}.{SIDECAR_EXT}", file.display()));
        let annotations = self.annotations_path(&entry);
        let parent = annotations.parent().expect("inside the project");
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        if sidecar.is_file() && !annotations.exists() {
            std::fs::copy(&sidecar, &annotations).map_err(|e| io(&sidecar, e))?;
        }

        self.manifest.files.push(entry);
        self.save()?;
        Ok(self.manifest.files.last().expect("just pushed"))
    }

    /// Put a file into the project's directory (a copy, unless it is there
    /// already) and register it. The role is guessed from the name when not
    /// given, so a library lands next to the binary that loads it.
    pub fn import(&mut self, file: &Path, role: Option<Role>, raw: RawOptions) -> Result<&Entry> {
        if !file.is_file() {
            return Err(Error::not_found(format!("no file at {}", file.display())));
        }
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::bad("not a file name"))?;
        let role = role.unwrap_or_else(|| guess_role(&name));
        let dir = std::path::absolute(&self.dir).map_err(|e| io(&self.dir, e))?;
        let abs = std::path::absolute(file).map_err(|e| io(file, e))?;
        let target = if abs.parent() == Some(dir.as_path()) {
            abs
        } else {
            // the project's own files live in the same directory
            if matches!(name.as_str(), MANIFEST | "files" | "cache") {
                return Err(Error::bad(format!("{name} is reserved by the project")));
            }
            let target = dir.join(&name);
            if target.exists() {
                return Err(Error::bad(format!("{name} is already in the project")));
            }
            std::fs::copy(&abs, &target).map_err(|e| io(&abs, e))?;
            target
        };
        self.add(&target, role, None, raw)
    }

    /// The cached results of a file, if they still describe it.
    pub fn cached(&self, e: &Entry) -> Option<Cached> {
        let text = std::fs::read_to_string(self.cache_path(e)).ok()?;
        let cached: Cached = serde_json::from_str(&text).ok()?;
        let data = std::fs::read(self.file_path(e)).ok()?;
        (cached.analyzer == env!("CARGO_PKG_VERSION")
            && cached.raw == e.raw
            && cached.sha256 == sha256(&data))
        .then_some(cached)
    }

    /// Analyse a file and cache the results, unless the cache is current.
    pub fn analyze(&self, id: &str) -> Result<Cached> {
        let e = self.entry(id)?;
        if e.role == Role::Debug {
            return Err(Error::bad("debug files are not analysed yet"));
        }
        if let Some(cached) = self.cached(e) {
            return Ok(cached);
        }
        let path = self.file_path(e);
        let data = std::fs::read(&path).map_err(|err| io(&path, err))?;
        let sha256 = sha256(&data);
        let prog = analyze_bytes(&path.to_string_lossy(), data, &e.raw.to_load_options()?)?;
        let info = &prog.bin.info;
        let cached = Cached {
            analyzer: env!("CARGO_PKG_VERSION").into(),
            sha256,
            raw: e.raw.clone(),
            format: format!("{:?}", info.format),
            arch: format!("{:?}", info.arch),
            functions: prog.functions.len(),
            imports: prog.bin.imports.len(),
            exports: prog.bin.exports.len(),
            libraries: info.libraries.clone(),
        };
        write_json(&self.cache_path(e), &cached)?;
        Ok(cached)
    }
}

/// Shared libraries are told apart by name; anything else is a binary.
fn guess_role(name: &str) -> Role {
    let lower = name.to_ascii_lowercase();
    let library = lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".so")
        || lower.contains(".so.");
    if library { Role::Library } else { Role::Binary }
}

fn valid_id(id: &str) -> bool {
    !matches!(id, "" | "." | "..") && !id.contains(['/', '\\', ':'])
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
