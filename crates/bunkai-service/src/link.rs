//! Connects the imports of a binary to the exports of the libraries it loads.
//!
//! Where the libraries are is a [`Libraries`] value: the directory of the
//! analysed file now, the library files of a project once there is one. The
//! linking itself only asks it for a file by library name.

use bunkai_core::{Binary, Format, LoadOptions};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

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

/// Where a binary looks for its libraries beyond the plain list: the directory it is in
/// (`$ORIGIN`, `@loader_path`) and the directories its `RPATH` / `RUNPATH` / `LC_RPATH`
/// name, then those of the binaries that loaded it (an `@rpath` of a dylib is looked up
/// through the whole chain).
#[derive(Clone)]
struct Ctx {
    origin: PathBuf,
    search: Vec<PathBuf>,
}

/// A library file that is loaded: what it exports and what it hands on.
struct Lib {
    file: PathBuf,
    format: Format,
    exports: HashMap<String, u64>,
    /// exports defined in another library: the name to the forwarder string
    forwards: HashMap<String, String>,
    needed: Vec<String>,
    reexports: Vec<String>,
    ctx: Ctx,
}

fn dir_of(file: &Path) -> PathBuf {
    match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// A directory of `RPATH` / `LC_RPATH` as a path: `$ORIGIN` and `@loader_path` are the
/// directory of the file that names it, `@executable_path` that of the analysed file.
fn expand(entry: &str, origin: &Path, exe_dir: &Path) -> PathBuf {
    for (prefix, base) in [
        ("${ORIGIN}", origin),
        ("$ORIGIN", origin),
        ("@loader_path", origin),
        ("@executable_path", exe_dir),
    ] {
        if let Some(rest) = entry.strip_prefix(prefix) {
            let rest = rest.trim_start_matches(['/', '\\']);
            return if rest.is_empty() {
                base.to_path_buf()
            } else {
                base.join(rest)
            };
        }
    }
    PathBuf::from(entry)
}

fn context(bin: &Binary, file: &Path, exe_dir: &Path, parent: Option<&Ctx>) -> Ctx {
    let origin = dir_of(file);
    let mut search: Vec<PathBuf> = bin
        .info
        .search_paths
        .iter()
        .map(|p| expand(p, &origin, exe_dir))
        .collect();
    if let Some(p) = parent {
        search.extend(p.search.iter().cloned());
    }
    Ctx { origin, search }
}

struct Linker<'a> {
    libs: &'a Libraries,
    own: &'a str,
    exe_dir: PathBuf,
    loaded: HashMap<PathBuf, Option<Rc<Lib>>>,
}

impl Linker<'_> {
    /// The file that a library name means for a binary with the context `ctx`.
    fn locate(&self, name: &str, ctx: &Ctx) -> Option<PathBuf> {
        let is_file = |p: &PathBuf| p.is_file().then(|| p.clone());
        if let Some(rest) = name.strip_prefix("@rpath/") {
            if let Some(f) = ctx
                .search
                .iter()
                .map(|d| d.join(rest))
                .find_map(|p| is_file(&p))
            {
                return Some(f);
            }
        } else if name.starts_with("@loader_path") || name.starts_with("@executable_path") {
            if let Some(f) = is_file(&expand(name, &ctx.origin, &self.exe_dir)) {
                return Some(f);
            }
        } else {
            let want = file_part(name);
            if let Some(f) = ctx
                .search
                .iter()
                .map(|d| d.join(want))
                .find_map(|p| is_file(&p))
            {
                return Some(f);
            }
        }
        Libraries::Dir(ctx.origin.clone())
            .find(name)
            .or_else(|| self.libs.find(name))
    }

    fn load(&mut self, file: PathBuf, parent: &Ctx) -> Option<Rc<Lib>> {
        if file.to_string_lossy() == self.own {
            return None;
        }
        if let Some(l) = self.loaded.get(&file) {
            return l.clone();
        }
        let lib = (|| {
            let data = std::fs::read(&file).ok()?;
            let bin = Binary::load(&file.to_string_lossy(), data, &LoadOptions::default()).ok()?;
            let mut exports = HashMap::new();
            let mut forwards = HashMap::new();
            for e in &bin.exports {
                match &e.forwarder {
                    None => {
                        exports.insert(e.name.clone(), e.addr);
                    }
                    Some(f) => {
                        forwards.insert(e.name.clone(), f.clone());
                    }
                }
            }
            let ctx = context(&bin, &file, &self.exe_dir, Some(parent));
            Some(Rc::new(Lib {
                file: file.clone(),
                format: bin.info.format,
                exports,
                forwards,
                needed: bin.info.libraries.clone(),
                reexports: bin.info.reexports.clone(),
                ctx,
            }))
        })();
        self.loaded.insert(file, lib.clone());
        lib
    }

    fn open(&mut self, name: &str, ctx: &Ctx) -> Option<Rc<Lib>> {
        let file = self.locate(name, ctx)?;
        self.load(file, ctx)
    }

    /// The export `sym` of `lib`, followed through forwarders and re-exported libraries.
    fn lookup(&mut self, lib: &Rc<Lib>, sym: &str, seen: &mut HashSet<PathBuf>) -> Option<Link> {
        if !seen.insert(lib.file.clone()) {
            return None;
        }
        if let Some(&addr) = lib.exports.get(sym) {
            return Some(Link {
                file: lib.file.to_string_lossy().into_owned(),
                addr,
            });
        }
        if let Some(target) = lib.forwards.get(sym) {
            let (dll, name) = if lib.format == Format::Pe {
                // `DLL.name`; an ordinal (`DLL.#12`) has no name to look up
                let (dll, name) = target.rsplit_once('.')?;
                (format!("{dll}.dll"), name)
            } else {
                let (dll, name) = target.split_once('!')?;
                (dll.to_string(), name)
            };
            if let Some(next) = self.open(&dll, &lib.ctx)
                && let Some(l) = self.lookup(&next, name, seen)
            {
                return Some(l);
            }
        }
        for name in &lib.reexports {
            if let Some(next) = self.open(name, &lib.ctx)
                && let Some(l) = self.lookup(&next, sym, seen)
            {
                return Some(l);
            }
        }
        None
    }

    /// The libraries that a binary loads, directly and through each other, in the order the
    /// loader searches them (breadth first).
    fn closure(&mut self, needed: &[String], root: &Ctx) -> Vec<Rc<Lib>> {
        let mut out: Vec<Rc<Lib>> = vec![];
        let mut seen = HashSet::new();
        let mut queue: VecDeque<(String, Ctx)> =
            needed.iter().map(|n| (n.clone(), root.clone())).collect();
        while let Some((name, ctx)) = queue.pop_front() {
            let Some(lib) = self.open(&name, &ctx) else {
                continue;
            };
            if !seen.insert(lib.file.clone()) {
                continue;
            }
            queue.extend(lib.needed.iter().map(|n| (n.clone(), lib.ctx.clone())));
            out.push(lib);
        }
        out
    }
}

/// The link of every import that a library of `libs` exports, by the slot of the import.
///
/// An import that names its library (PE, Mach-O) is looked up there only, then in what
/// that library forwards or re-exports. One that does not (ELF) is looked up in the
/// needed libraries and the ones they need, in loading order. `RPATH` / `RUNPATH` and
/// `@rpath` add the places where a library is looked for.
pub fn link(bin: &Binary, libs: &Libraries) -> BTreeMap<u64, Link> {
    let file = Path::new(bin.info.path.as_str());
    let exe_dir = dir_of(file);
    let root = context(bin, file, &exe_dir, None);
    let mut linker = Linker {
        libs,
        own: bin.info.path.as_str(),
        exe_dir,
        loaded: HashMap::new(),
    };
    let mut named: HashMap<String, Option<Rc<Lib>>> = HashMap::new();
    let mut all: Option<Vec<Rc<Lib>>> = None;
    let mut links = BTreeMap::new();
    for i in &bin.imports {
        let candidates: Vec<Rc<Lib>> = match i.library.as_str() {
            "" | "(reloc)" => all
                .get_or_insert_with(|| linker.closure(&bin.info.libraries, &root))
                .clone(),
            lib => named
                .entry(lib.to_string())
                .or_insert_with(|| linker.open(lib, &root))
                .iter()
                .cloned()
                .collect(),
        };
        for lib in candidates {
            if let Some(l) = linker.lookup(&lib, &i.name, &mut HashSet::new()) {
                links.insert(i.slot, l);
                break;
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples");

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bunkai-linkunit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn linker<'a>(libs: &'a Libraries, exe_dir: &Path) -> Linker<'a> {
        Linker {
            libs,
            own: "",
            exe_dir: exe_dir.to_path_buf(),
            loaded: HashMap::new(),
        }
    }

    fn fake(file: &Path, format: Format) -> Lib {
        Lib {
            file: file.to_path_buf(),
            format,
            exports: HashMap::new(),
            forwards: HashMap::new(),
            needed: vec![],
            reexports: vec![],
            ctx: Ctx {
                origin: dir_of(file),
                search: vec![],
            },
        }
    }

    #[test]
    fn expands_the_origin_variables() {
        let (o, e) = (Path::new("/a/lib"), Path::new("/a/bin"));
        assert_eq!(expand("$ORIGIN/../lib", o, e), Path::new("/a/lib/../lib"));
        assert_eq!(expand("${ORIGIN}", o, e), o);
        assert_eq!(expand("@loader_path/x", o, e), Path::new("/a/lib/x"));
        assert_eq!(
            expand("@executable_path/../Frameworks", o, e),
            Path::new("/a/bin/../Frameworks")
        );
        assert_eq!(expand("/opt/lib", o, e), Path::new("/opt/lib"));
    }

    #[test]
    fn rpath_directories_are_searched_before_the_libraries_list() {
        let d = dir("rpath");
        std::fs::create_dir_all(d.join("deep")).unwrap();
        std::fs::copy(
            Path::new(SAMPLES).join("libgreet.so"),
            d.join("deep/libgreet.so"),
        )
        .unwrap();
        let libs = Libraries::Files(vec![]);
        let l = linker(&libs, &d);
        let ctx = Ctx {
            origin: d.clone(),
            search: vec![d.join("deep")],
        };
        assert_eq!(
            l.locate("libgreet.so", &ctx),
            Some(d.join("deep/libgreet.so"))
        );
        assert_eq!(
            l.locate("@rpath/libgreet.so", &ctx),
            Some(d.join("deep/libgreet.so"))
        );
        assert_eq!(
            l.locate("@loader_path/deep/libgreet.so", &ctx),
            Some(d.join("deep/libgreet.so"))
        );
        let none = Ctx {
            origin: d.clone(),
            search: vec![],
        };
        assert_eq!(l.locate("@rpath/libgreet.so", &none), None);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn follows_pe_forwarders_and_macho_reexports() {
        let d = dir("forward");
        let real = d.join("greetlib.dll");
        std::fs::copy(Path::new(SAMPLES).join("libgreet.so"), &real).unwrap();
        let outer = d.join("outer.dll");
        let wrap = d.join("wrap.dylib");
        std::fs::write(&outer, b"").unwrap();
        std::fs::write(&wrap, b"").unwrap();

        let libs = Libraries::Files(vec![]);
        let mut l = linker(&libs, &d);
        let mut pe = fake(&outer, Format::Pe);
        pe.forwards
            .insert("alias".into(), "greetlib.greet_add".into());
        pe.forwards
            .insert("by_ordinal".into(), "greetlib.#4".into());
        let pe = Rc::new(pe);
        let mut mo = fake(&wrap, Format::MachO);
        mo.reexports.push("greetlib.dll".into());
        mo.forwards.insert(
            "renamed".into(),
            "@loader_path/greetlib.dll!greet_twice".into(),
        );
        let mo = Rc::new(mo);
        l.loaded.insert(outer, Some(pe.clone()));
        l.loaded.insert(wrap, Some(mo.clone()));

        let hit =
            |l: &mut Linker, lib: &Rc<Lib>, sym: &str| l.lookup(lib, sym, &mut HashSet::new());
        assert_eq!(
            hit(&mut l, &pe, "alias").unwrap().file,
            real.to_string_lossy()
        );
        assert!(hit(&mut l, &pe, "by_ordinal").is_none());
        assert!(hit(&mut l, &mo, "greet_add").is_some());
        assert!(hit(&mut l, &mo, "renamed").is_some());
        assert!(hit(&mut l, &mo, "missing").is_none());
        std::fs::remove_dir_all(d).unwrap();
    }
}
