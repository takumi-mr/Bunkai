//! A project groups several related files (an executable, the libraries it
//! loads, debug files) and keeps what is known about them in one directory:
//!
//! ```text
//! <dir>/bunkai-project.json        the file list
//! <dir>/files/<id>/annotations.json  names and comments, per file
//! <dir>/cache/<id>.json            analysis summary, rebuilt when stale
//! <dir>/cache/<id>.analysis.msgpack  built-in pass output
//! ```

mod analysis_cache;

use crate::{Error, RawOptions, Result, SIDECAR_EXT, analyze_binary, load_binary};
use bunkai_core::Program;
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
    /// a script or a directory of them, read where it is (ADR-0068)
    Source,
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
    /// A file inside the archive that `path` names (a native library of an APK, as
    /// `lib/arm64-v8a/libfoo.so`); the entry is that file, not the archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// load options of a headerless file
    #[serde(default, skip_serializing_if = "RawOptions::is_default")]
    pub raw: RawOptions,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    files: Vec<Entry>,
}

/// The small summary shown by `project info`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cached {
    /// The analyzer, input hashes and raw loading options determine cache validity.
    pub analyzer: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub debug_sha256: Vec<String>,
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

    /// The file to show when the project itself is opened: a binary, or else a source tree.
    pub fn main_entry(&self) -> Result<&Entry> {
        self.manifest
            .files
            .iter()
            .find(|e| e.role == Role::Binary)
            .or_else(|| self.manifest.files.iter().find(|e| e.role == Role::Source))
            .ok_or_else(|| Error::not_found("the project has no binary and no sources"))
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

    fn cache_dir(&self) -> Result<PathBuf> {
        let root = std::fs::canonicalize(&self.dir).map_err(|error| io(&self.dir, error))?;
        let dir = root.join("cache");
        std::fs::create_dir_all(&dir).map_err(|error| io(&dir, error))?;
        if std::fs::canonicalize(&dir).map_err(|error| io(&dir, error))? != dir {
            return Err(Error::bad("the cache directory must be inside the project"));
        }
        Ok(dir)
    }

    fn read_summary(&self, e: &Entry) -> Option<Cached> {
        let path = self.cache_path(e);
        if !path.symlink_metadata().ok()?.is_file() {
            return None;
        }
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn write_summary(&self, e: &Entry, summary: &Cached) -> Result<()> {
        let path = self.cache_dir()?.join(format!("{}.json", e.id));
        analysis_cache::replace(&path, |file| {
            serde_json::to_writer_pretty(file, summary)
                .map_err(|error| Error::internal(error.to_string()))
        })
    }

    /// Register a file. Annotations made on it before are copied into the project.
    pub fn add(
        &mut self,
        file: &Path,
        role: Role,
        of: Option<&str>,
        raw: RawOptions,
    ) -> Result<&Entry> {
        if role == Role::Source {
            return self.add_sources(file, of, raw);
        }
        let dsym;
        let file = if role == Role::Debug
            && file.is_dir()
            && file
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dsym"))
        {
            dsym = dsym_file(file)?;
            dsym.as_path()
        } else {
            file
        };
        if !file.is_file() {
            return Err(Error::not_found(format!("no file at {}", file.display())));
        }
        match (role, of) {
            (Role::Debug, Some(of)) => {
                if self.entry(of)?.role == Role::Source {
                    return Err(Error::bad(format!("{of} is a source tree, not a binary")));
                }
            }
            (Role::Debug, None) => {
                return Err(Error::bad("a debug file needs the file it describes"));
            }
            (_, Some(_)) => return Err(Error::bad("only debug files describe another file")),
            _ => {}
        }
        raw.to_load_options()?;
        let path = stored_path(&self.dir, file)?;
        if self
            .manifest
            .files
            .iter()
            .any(|e| e.path == path && e.member.is_none())
        {
            return Err(Error::bad(format!("{path} is already in the project")));
        }
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::bad("not a file name"))?;
        let entry = Entry {
            id: self.free_id(&name),
            path,
            role,
            of: of.map(String::from),
            member: None,
            raw,
        };

        let sidecar = PathBuf::from(format!("{}.{SIDECAR_EXT}", file.display()));
        let annotations = self.annotations_path(&entry);
        let parent = annotations.parent().expect("inside the project");
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
        if sidecar.is_file() && !annotations.exists() {
            std::fs::copy(&sidecar, &annotations).map_err(|e| io(&sidecar, e))?;
        }

        // the native libraries of an APK are files of the project, like the APK itself
        let members = if role == Role::Binary {
            self.native_members(file, &entry)
        } else {
            vec![]
        };
        let first = self.manifest.files.len();
        self.manifest.files.push(entry);
        for member in members {
            let e = Entry {
                id: self.free_id(&member.id),
                ..member
            };
            std::fs::create_dir_all(self.dir.join("files").join(&e.id))
                .map_err(|err| io(&self.dir, err))?;
            self.manifest.files.push(e);
        }
        self.save()?;
        Ok(&self.manifest.files[first])
    }

    /// Register a script or a directory of them. The project only refers to it: nothing is
    /// copied, and there is nothing to keep about it.
    fn add_sources(&mut self, tree: &Path, of: Option<&str>, raw: RawOptions) -> Result<&Entry> {
        if of.is_some() || !raw.is_default() {
            return Err(Error::bad("a source tree has no options"));
        }
        // absolute: `.` has no name
        let tree = std::path::absolute(tree).map_err(|e| io(tree, e))?;
        // this fails when there is nothing to scan
        crate::sources::Sources::open(&tree.to_string_lossy())?;
        let mut path = stored_path(&self.dir, &tree)?;
        if path.is_empty() {
            path.push('.');
        }
        if self.manifest.files.iter().any(|e| e.path == path) {
            return Err(Error::bad(format!("{path} is already in the project")));
        }
        let name = tree
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::bad("not a file name"))?;
        self.manifest.files.push(Entry {
            id: self.free_id(&name),
            path,
            role: Role::Source,
            of: None,
            member: None,
            raw,
        });
        self.save()?;
        Ok(&self.manifest.files[self.manifest.files.len() - 1])
    }

    /// An id not used yet, built from a file name. Compared without case: ids are file
    /// names, also on Windows and macOS.
    fn free_id(&self, name: &str) -> String {
        let taken = |id: &str| {
            self.manifest
                .files
                .iter()
                .any(|e| e.id.eq_ignore_ascii_case(id))
        };
        std::iter::once(name.to_string())
            .chain((2..).map(|n| format!("{name}-{n}")))
            .find(|id| !taken(id))
            .expect("endless candidates")
    }

    /// The entries (with provisional ids) for the native libraries of `file` if it is an APK.
    fn native_members(&self, file: &Path, apk: &Entry) -> Vec<Entry> {
        use std::io::Read;
        let mut head = [0u8; 4];
        let is_zip = std::fs::File::open(file)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok()
            && &head == b"PK\x03\x04";
        if !is_zip {
            return vec![];
        }
        let Ok(data) = std::fs::read(file) else {
            return vec![];
        };
        if !bunkai_core::android::is_apk(&data) {
            return vec![];
        }
        let Ok(report) = bunkai_core::android::inspect(&data) else {
            return vec![];
        };
        report
            .entries
            .into_iter()
            .filter(|e| e.kind == bunkai_core::android::EntryKind::NativeLib)
            .map(|e| Entry {
                // `/` and `:` cannot be in an id
                id: format!("{}!{}", apk.id, e.name.replace(['/', '\\'], "_")),
                path: apk.path.clone(),
                role: Role::Binary,
                of: None,
                member: Some(e.name),
                raw: RawOptions::default(),
            })
            .collect()
    }

    /// The bytes of an entry: the file, or the archive member it stands for.
    fn read_entry(&self, e: &Entry) -> Result<Vec<u8>> {
        let path = self.file_path(e);
        let data = std::fs::read(&path).map_err(|err| io(&path, err))?;
        match &e.member {
            None => Ok(data),
            Some(member) => bunkai_core::android::extract(&data, member)
                .map_err(|err| Error::bad(format!("{}: {err}", path.display()))),
        }
    }

    /// The name a file is analysed under: for an archive member, `app.apk!/lib/x/libfoo.so`.
    pub fn display_path(&self, e: &Entry) -> String {
        let path = self.file_path(e).to_string_lossy().into_owned();
        match &e.member {
            None => path,
            Some(m) => format!("{path}{}{m}", bunkai_core::android::ENTRY_SEP),
        }
    }

    /// Put a file into the project's directory (a copy, unless it is there
    /// already) and register it. The role is guessed from the name when not
    /// given, so a library lands next to the binary that loads it. A source tree stays where
    /// it is.
    pub fn import(&mut self, file: &Path, role: Option<Role>, raw: RawOptions) -> Result<&Entry> {
        if role == Some(Role::Source) {
            return self.add(file, Role::Source, None, raw);
        }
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

    /// Whether the project's own directory holds the file (a copy made by `import`),
    /// as opposed to a file that is only referred to.
    fn owns(&self, e: &Entry) -> bool {
        let path = Path::new(&e.path);
        // the sources are the author's, also when they are below the project's directory
        e.role != Role::Source
            && path.is_relative()
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    }

    /// Take a file out of the project, with the debug files that describe it, its
    /// annotations and its cached results. The file itself is deleted only when the project
    /// holds the copy; a file that is only referred to stays where it is.
    /// Returns the ids that were removed.
    pub fn remove(&mut self, id: &str) -> Result<Vec<String>> {
        self.entry(id)?;
        let gone: Vec<Entry> = self
            .manifest
            .files
            .iter()
            .filter(|e| {
                e.id == id
                    || e.of.as_deref() == Some(id)
                    // the libraries of an APK go with it
                    || self
                        .entry(id)
                        .is_ok_and(|a| a.member.is_none() && e.member.is_some() && e.path == a.path)
            })
            .cloned()
            .collect();
        // the manifest goes first: a half-removed file is a stray file, not a broken project
        self.manifest
            .files
            .retain(|e| !gone.iter().any(|g| g.id == e.id));
        self.save()?;
        for e in &gone {
            if valid_id(&e.id) {
                let _ = std::fs::remove_dir_all(self.dir.join("files").join(&e.id));
                let _ = std::fs::remove_file(self.cache_path(e));
                let _ = std::fs::remove_file(
                    self.dir
                        .join("cache")
                        .join(format!("{}.analysis.msgpack", e.id)),
                );
            }
            let used = self.manifest.files.iter().any(|o| o.path == e.path);
            if self.owns(e) && !used {
                let _ = std::fs::remove_file(self.file_path(e));
            }
        }
        Ok(gone.into_iter().map(|e| e.id).collect())
    }

    /// Put a new version of a file in place of the one the project holds. Its id,
    /// role, annotations and load options stay; the cached results are rebuilt because the
    /// file's hash changed. Only a copy the project holds can be replaced.
    pub fn replace(&self, id: &str, file: &Path) -> Result<&Entry> {
        let e = self.entry(id)?.clone();
        if e.member.is_some() {
            return Err(Error::bad(format!(
                "{id} is part of {}: replace the archive",
                e.path
            )));
        }
        if e.role == Role::Source {
            return Err(Error::bad(format!(
                "{id} is a source tree: it is read where it is, there is nothing to replace"
            )));
        }
        if !self.owns(&e) {
            return Err(Error::bad(format!(
                "{} is outside the project: remove it and add the new file",
                e.path
            )));
        }
        if !file.is_file() {
            return Err(Error::not_found(format!("no file at {}", file.display())));
        }
        let target = self.file_path(&e);
        let same = matches!(
            (std::fs::canonicalize(file), std::fs::canonicalize(&target)),
            (Ok(a), Ok(b)) if a == b
        );
        if !same {
            let dir = target.parent().unwrap_or(Path::new("."));
            let tmp = tempfile::NamedTempFile::new_in(dir).map_err(|err| io(dir, err))?;
            std::fs::copy(file, tmp.path()).map_err(|err| io(file, err))?;
            tmp.persist(&target).map_err(|err| io(&target, err.error))?;
        }
        self.entry(id)
    }

    /// The cached results of a file, if they still describe it.
    pub fn cached(&self, e: &Entry) -> Option<Cached> {
        if e.role == Role::Source {
            return None;
        }
        let cached = self.read_summary(e)?;
        let data = self.read_entry(e).ok()?;
        (cached.analyzer == env!("CARGO_PKG_VERSION")
            && cached.raw == e.raw
            && cached.sha256 == sha256(&data)
            && cached.debug_sha256
                == self
                    .debug_files(e)
                    .ok()?
                    .iter()
                    .map(|bytes| sha256(bytes))
                    .collect::<Vec<_>>())
        .then_some(cached)
    }

    /// Warm the analysis cache and return the summary.
    pub fn analyze(&self, id: &str) -> Result<Cached> {
        let e = self.entry(id)?;
        let (_, summary) = self.load_analysis(e, true)?;
        if self.read_summary(e).as_ref() != Some(&summary) {
            self.write_summary(e, &summary)?;
        }
        Ok(summary)
    }

    pub(crate) fn open_program(&self, e: &Entry) -> Result<Program> {
        let (program, summary) = self.load_analysis(e, false)?;
        if self.read_summary(e).as_ref() != Some(&summary) {
            // A project on a read-only filesystem can still be opened.
            let _ = self.write_summary(e, &summary);
        }
        Ok(program)
    }

    fn debug_files(&self, e: &Entry) -> Result<Vec<Vec<u8>>> {
        self.manifest
            .files
            .iter()
            .filter(|entry| entry.role == Role::Debug && entry.of.as_deref() == Some(e.id.as_str()))
            .map(|entry| self.read_entry(entry))
            .collect()
    }

    fn load_analysis(&self, e: &Entry, require_cache: bool) -> Result<(Program, Cached)> {
        if !valid_id(&e.id) {
            return Err(Error::bad(format!("bad file id '{}'", e.id)));
        }
        if e.role == Role::Debug {
            return Err(Error::bad(
                "debug files are analysed with their target binary",
            ));
        }
        if e.role == Role::Source {
            return Err(Error::bad(format!(
                "{} is a source tree, not a program",
                e.id
            )));
        }
        let path = self.display_path(e);
        let data = self.read_entry(e)?;
        let debug_files = self.debug_files(e)?;
        let debug_sha256 = debug_files.iter().map(|bytes| sha256(bytes)).collect();
        let key = analysis_cache::Key::new(sha256(&data), debug_sha256, &e.raw);
        let mut bin = load_binary(&path, data, &e.raw.to_load_options()?)?;
        for bytes in &debug_files {
            bin.attach_debug_file(bytes)
                .map_err(|err| Error::bad(err.to_string()))?;
        }
        // the results of a pipeline with passes left out are not what a cache stands for
        let complete = crate::config::pipeline().is_complete();
        if require_cache && !complete {
            return Err(Error::bad(
                "a project keeps the results of every pass: do not choose `passes` in bunkai.toml",
            ));
        }
        let cache_path = match self.cache_dir() {
            _ if !complete => None,
            Ok(dir) => Some(dir.join(format!("{}.analysis.msgpack", e.id))),
            Err(error) if require_cache => return Err(error),
            Err(_) => None,
        };
        let snapshot = cache_path
            .as_deref()
            .and_then(|path| analysis_cache::read(path, &key));
        let program = if let Some(snapshot) = snapshot {
            snapshot.restore(bin)?
        } else {
            let program = analyze_binary(bin)?;
            if let Some(path) = &cache_path {
                let result = analysis_cache::write(path, &key, &program);
                if require_cache {
                    result?;
                }
            }
            program
        };
        let summary = key.summary(&program);
        Ok((program, summary))
    }
}

fn dsym_file(bundle: &Path) -> Result<PathBuf> {
    let directory = bundle.join("Contents/Resources/DWARF");
    let entries = std::fs::read_dir(&directory).map_err(|error| io(&directory, error))?;
    let mut payload = None;
    for entry in entries {
        let entry = entry.map_err(|error| io(&directory, error))?;
        let path = entry.path();
        if path.is_file() && payload.replace(path).is_some() {
            return Err(Error::bad(
                "dSYM has multiple payloads; select a file inside Contents/Resources/DWARF",
            ));
        }
    }
    payload.ok_or_else(|| Error::bad("dSYM has no DWARF payload"))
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
