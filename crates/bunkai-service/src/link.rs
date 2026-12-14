//! Connects the imports of a binary to the exports of the libraries it loads.
//!
//! Where the libraries are is a [`Libraries`] value: the directory of the
//! analysed file now, the library files of a project once there is one. The
//! linking itself only asks it for a file by library name.

use bunkai_core::{Binary, LoadOptions};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Where the libraries of a binary can be found.
#[derive(Debug, Clone)]
pub enum Libraries {
    /// every file of a directory (the analysed file's own)
    Dir(PathBuf),
    /// an explicit list of files (the library files of a project)
    Files(Vec<PathBuf>),
}

/// The part of a library name that names a file: `libc.so.6` of `/lib/libc.so.6`,
/// `libSystem.B.dylib` of `/usr/lib/libSystem.B.dylib`, `a.dll` of `dir\a.dll`.
fn file_part(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

impl Libraries {
    /// The directory a file is in.
    pub fn beside(file: &Path) -> Libraries {
        let dir = match file.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        Libraries::Dir(dir)
    }

    /// The file for a library name, if there is one. Case does not matter: DLL
    /// names do not have one, and the files may have been copied around.
    pub fn find(&self, name: &str) -> Option<PathBuf> {
        let want = file_part(name);
        if want.is_empty() {
            return None;
        }
        match self {
            Libraries::Dir(dir) => {
                let exact = dir.join(want);
                if exact.is_file() {
                    return Some(exact);
                }
                std::fs::read_dir(dir)
                    .ok()?
                    .flatten()
                    .find(|e| {
                        e.file_name().to_string_lossy().eq_ignore_ascii_case(want)
                            && e.path().is_file()
                    })
                    .map(|e| e.path())
            }
            Libraries::Files(files) => files
                .iter()
                .find(|f| {
                    f.file_name()
                        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(want))
                })
                .cloned(),
        }
    }
}

/// Where an import ends up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    /// the library file
    pub file: String,
    /// address of the export in that file
    pub addr: u64,
}

struct Found {
    file: PathBuf,
    exports: HashMap<String, u64>,
}

fn load_exports(libs: &Libraries, name: &str, own: &str) -> Option<Found> {
    let file = libs.find(name)?;
    if file.to_string_lossy() == own {
        return None;
    }
    let data = std::fs::read(&file).ok()?;
    let bin = Binary::load(&file.to_string_lossy(), data, &LoadOptions::default()).ok()?;
    let exports = bin
        .exports
        .iter()
        .filter(|e| e.forwarder.is_none())
        .map(|e| (e.name.clone(), e.addr))
        .collect();
    Some(Found { file, exports })
}

/// The link of every import that a library of `libs` exports, by the slot of the import.
///
/// An import that names its library (PE, Mach-O) is looked up there only. One
/// that does not (ELF) is looked up in the needed libraries in order.
pub fn link(bin: &Binary, libs: &Libraries) -> BTreeMap<u64, Link> {
    let own = bin.info.path.as_str();
    let mut loaded: HashMap<String, Option<Found>> = HashMap::new();
    let mut links = BTreeMap::new();
    for i in &bin.imports {
        let named = [i.library.as_str()];
        let candidates: Vec<&str> = match i.library.as_str() {
            "" | "(reloc)" => bin.info.libraries.iter().map(String::as_str).collect(),
            _ => named.to_vec(),
        };
        for lib in candidates {
            let found = loaded
                .entry(lib.to_string())
                .or_insert_with(|| load_exports(libs, lib, own));
            if let Some(f) = found
                && let Some(&addr) = f.exports.get(&i.name)
            {
                links.insert(
                    i.slot,
                    Link {
                        file: f.file.to_string_lossy().into_owned(),
                        addr,
                    },
                );
                break;
            }
        }
    }
    links
}
