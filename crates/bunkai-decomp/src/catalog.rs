//! The catalog: what is known about library code, kept as data files.
//!
//! Each file under `catalog/` is one *library*: a named group of entries with a short
//! description and the operating systems it applies to. Knowing a library is a matter
//! of adding a file, not of writing code. Today the catalog holds function
//! prototypes (`catalog/protos/`); see [`crate::proto`] for how they are applied.
//!
//! A file is plain text:
//!
//! ```text
//! @name libc
//! @description C library and POSIX functions
//! @os any
//! // a comment
//! size_t strlen(const char *)
//! int sscanf(const char *, const char *, ...)
//! ```
//!
//! Lines starting with `@` set the library's attributes; the other lines are entries.
//!
//! Function signatures (`catalog/sigs/`) identify library code that a stripped binary
//! carries (a statically linked `memcpy`). One file holds the functions of one library
//! build for one architecture; an entry is the name, the size and the hash of the code
//! with the linker-filled bytes blanked (see `bunkai_core::signature`):
//!
//! ```text
//! @name glibc-2.39
//! @description GNU C library 2.39, Ubuntu 24.04
//! @arch x86_64
//! memcpy 112 9f3a6c01d2e47b58
//! ```
//!
//! Structure layouts (`catalog/types/`) are kept per library version and architecture,
//! because the same name can differ between builds (`struct stat` of glibc 2.33 and
//! 2.39, or of musl and glibc). One file is one build; its structures give each field's
//! offset, name and C type:
//!
//! ```text
//! @name glibc
//! @version 2.39
//! @description GNU C library 2.39, LP64 x86-64
//! @os linux
//! @arch x86_64
//! struct stat 144
//! 0 st_dev : dev_t
//! 8 st_ino : ino_t
//! ```
//!
//! `@since` (optional) is the first version of the library whose layouts the file
//! describes; the file holds until the next one of the library takes over.
//!
//! A field line is `offset name : type`, and a structure runs until the next `struct`
//! line. Offsets are written out instead of derived, because the layout depends on the
//! build, not on the C rules alone. A type is a number of C, a pointer, `struct x` of the
//! same file or an array of those (`char[256]`).

use std::sync::OnceLock;

/// One field of a structure, at a fixed offset.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldDef {
    pub offset: u64,
    pub name: String,
    /// the C type as the file spells it (`dev_t`, `const char *`)
    pub ty: String,
}

/// A structure of one build: its size in bytes and its fields in offset order.
#[derive(Debug, Clone, PartialEq)]
pub struct StructDef {
    pub name: String,
    pub size: u64,
    pub fields: Vec<FieldDef>,
}

/// The structures of one library build (`glibc` 2.39 for x86-64).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TypeLibrary {
    pub name: String,
    /// the version as the file writes it (`2.39`); compared number by number
    pub version: String,
    /// the first version whose layouts this build describes (`@since`); the build
    /// holds until the next build of the library takes over. The version itself when
    /// the file does not say.
    pub since: String,
    pub description: String,
    /// operating systems whose binaries use it; `any` for all of them
    pub os: Vec<String>,
    /// as `Arch` prints it (`x86_64`); `any` for all of them
    pub arch: String,
    pub structs: Vec<StructDef>,
}

/// One function declaration, as the file spells it.
#[derive(Debug, Clone, PartialEq)]
pub struct Decl {
    pub name: &'static str,
    /// result type, stars included (`char *`)
    pub ret: &'static str,
    pub params: Vec<&'static str>,
    /// takes more arguments than listed (`sscanf`, `open`)
    pub variadic: bool,
}

/// A group of entries that belong together (`libc`, `win32`).
#[derive(Debug, Clone, PartialEq)]
pub struct Library {
    pub name: &'static str,
    pub description: &'static str,
    /// operating systems whose binaries use it (`windows`, `linux`, `macos`); `any` for
    /// all of them
    pub os: Vec<&'static str>,
    pub protos: Vec<Decl>,
}

/// A function of a library build, known by its code.
#[derive(Debug, Clone, PartialEq)]
pub struct Sig {
    pub name: String,
    /// size of the function in bytes
    pub size: u64,
    /// hash of its code (`bunkai_core::signature::Key::hash`)
    pub hash: u64,
}

/// The functions of one library build for one architecture.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SigLibrary {
    pub name: String,
    pub description: String,
    /// as `Arch` prints it (`x86_64`)
    pub arch: String,
    pub sigs: Vec<Sig>,
}

const PROTOS: [&str; 6] = [
    include_str!("../catalog/protos/libc.txt"),
    include_str!("../catalog/protos/libm.txt"),
    include_str!("../catalog/protos/msvcrt.txt"),
    include_str!("../catalog/protos/win32.txt"),
    include_str!("../catalog/protos/linux.txt"),
    include_str!("../catalog/protos/darwin.txt"),
];

/// Every library of the catalog, in the order they are consulted (a later entry of the
/// same name replaces an earlier one).
pub fn libraries() -> &'static [Library] {
    static L: OnceLock<Vec<Library>> = OnceLock::new();
    L.get_or_init(|| PROTOS.iter().map(|t| parse(t)).collect())
}

const SIGS: [&str; 0] = [];

/// Every signature library of the catalog.
pub fn signatures() -> &'static [SigLibrary] {
    static L: OnceLock<Vec<SigLibrary>> = OnceLock::new();
    L.get_or_init(|| SIGS.iter().map(|t| parse_sigs(t)).collect())
}

/// Read a signature file. Lines that are not entries are skipped.
pub fn parse_sigs(text: &str) -> SigLibrary {
    let mut lib = SigLibrary::default();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(attr) = line.strip_prefix('@') {
            let (key, value) = attr.split_once(' ').unwrap_or((attr, ""));
            let value = value.trim().to_string();
            match key {
                "name" => lib.name = value,
                "description" => lib.description = value,
                "arch" => lib.arch = value,
                _ => {}
            }
            continue;
        }
        let mut f = line.split_whitespace();
        if let (Some(name), Some(size), Some(hash)) = (f.next(), f.next(), f.next())
            && let (Ok(size), Ok(hash)) = (size.parse(), u64::from_str_radix(hash, 16))
        {
            lib.sigs.push(Sig {
                name: name.to_string(),
                size,
                hash,
            });
        }
    }
    lib
}

const TYPES: [&str; 8] = [
    include_str!("../catalog/types/darwin-15.5-x86_64.txt"),
    include_str!("../catalog/types/darwin-15.5-arm64.txt"),
    include_str!("../catalog/types/glibc-2.39-x86_64.txt"),
    include_str!("../catalog/types/glibc-2.39-arm64.txt"),
    include_str!("../catalog/types/glibc-2.39-riscv64.txt"),
    include_str!("../catalog/types/musl-1.2.5-x86_64.txt"),
    include_str!("../catalog/types/musl-1.2.5-arm64.txt"),
    include_str!("../catalog/types/musl-1.2.5-riscv64.txt"),
];

/// Every structure library of the catalog, one per build.
pub fn type_libraries() -> &'static [TypeLibrary] {
    static L: OnceLock<Vec<TypeLibrary>> = OnceLock::new();
    L.get_or_init(|| TYPES.iter().map(|t| parse_types(t)).collect())
}

/// The layout of structure `name` in library `library`.
///
/// `arch` narrows the builds to those for that architecture (`any` matches every
/// request); `None` takes any. `version` is the version of the library that the
/// target uses: the build in effect for it is the one with the newest `@since` that is
/// not newer than it. A version older than every build, or none for the structure,
/// gives `None`; a layout is never guessed from a newer build. Without a version, the
/// newest build that has the structure is taken.
pub fn find_struct(
    library: &str,
    arch: Option<&str>,
    version: Option<&str>,
    name: &str,
) -> Option<&'static StructDef> {
    select_struct(type_libraries(), library, arch, version, name)
}

fn select_struct<'a>(
    libs: &'a [TypeLibrary],
    library: &str,
    arch: Option<&str>,
    version: Option<&str>,
    name: &str,
) -> Option<&'a StructDef> {
    let wanted = version.map(version_key);
    libs.iter()
        .filter(|l| l.name == library)
        .filter(|l| arch.is_none_or(|a| l.arch == a || l.arch == "any"))
        .filter(|l| wanted.as_ref().is_none_or(|w| version_key(&l.since) <= *w))
        .filter_map(|l| {
            let s = l.structs.iter().find(|s| s.name == name)?;
            Some((version_key(&l.since), s))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, s)| s)
}

/// A version as numbers, so that `2.9` sorts before `2.10`.
fn version_key(v: &str) -> Vec<u64> {
    v.split('.').filter_map(|p| p.parse().ok()).collect()
}

/// Read a structure file. Lines that are not attributes or structures are skipped.
pub fn parse_types(text: &str) -> TypeLibrary {
    let mut lib = TypeLibrary::default();
    let mut current: Option<StructDef> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(attr) = line.strip_prefix('@') {
            let (key, value) = attr.split_once(' ').unwrap_or((attr, ""));
            let value = value.trim();
            match key {
                "name" => lib.name = value.to_string(),
                "version" => lib.version = value.to_string(),
                "since" => lib.since = value.to_string(),
                "description" => lib.description = value.to_string(),
                "os" => lib.os = value.split(',').map(|s| s.trim().to_string()).collect(),
                "arch" => lib.arch = value.to_string(),
                _ => {}
            }
        } else if let Some(rest) = line.strip_prefix("struct ") {
            lib.structs.extend(current.take());
            let mut f = rest.split_whitespace();
            if let (Some(name), Some(size)) = (f.next(), f.next())
                && let Ok(size) = size.parse()
            {
                current = Some(StructDef {
                    name: name.to_string(),
                    size,
                    fields: vec![],
                });
            }
        } else if let (Some(s), Some((head, ty))) = (current.as_mut(), line.split_once(':'))
            && let [offset, name] = head.split_whitespace().collect::<Vec<_>>()[..]
            && let Some(offset) = parse_offset(offset)
        {
            s.fields.push(FieldDef {
                offset,
                name: name.to_string(),
                ty: ty.trim().to_string(),
            });
        }
    }
    lib.structs.extend(current);
    if lib.since.is_empty() {
        lib.since = lib.version.clone();
    }
    lib
}

fn parse_offset(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

fn parse(text: &'static str) -> Library {
    let mut lib = Library {
        name: "",
        description: "",
        os: vec![],
        protos: vec![],
    };
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(attr) = line.strip_prefix('@') {
            let (key, value) = attr.split_once(' ').unwrap_or((attr, ""));
            let value = value.trim();
            match key {
                "name" => lib.name = value,
                "description" => lib.description = value,
                "os" => lib.os = value.split(',').map(str::trim).collect(),
                _ => {}
            }
        } else if let Some(d) = decl(line) {
            lib.protos.push(d);
        }
    }
    lib
}

fn decl(line: &'static str) -> Option<Decl> {
    let open = line.find('(')?;
    let head = &line[..open];
    // the name is the last identifier of the head; the rest (stars included) is the result type
    let cut = head
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let (ret, name) = (head[..cut].trim(), &head[cut..]);
    let inner = line[open + 1..].trim_end_matches(')');
    let mut params: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    let variadic = params.last() == Some(&"...");
    if variadic {
        params.pop();
    }
    Some(Decl {
        name,
        ret,
        params,
        variadic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libraries_carry_their_attributes() {
        let libs = libraries();
        assert!(libs.len() >= 3);
        for l in libs {
            assert!(
                !l.name.is_empty() && !l.description.is_empty(),
                "{}",
                l.name
            );
            assert!(!l.os.is_empty(), "{}", l.name);
            assert!(!l.protos.is_empty(), "{}", l.name);
        }
        let libc = libs.iter().find(|l| l.name == "libc").unwrap();
        assert_eq!(libc.os, vec!["any"]);
        let sscanf = libc.protos.iter().find(|d| d.name == "sscanf").unwrap();
        assert!(sscanf.variadic);
        assert_eq!(sscanf.params, vec!["const char *", "const char *"]);
    }

    #[test]
    fn a_signature_file_is_read() {
        let lib = parse_sigs(
            "@name t\n@arch x86_64\n// c\nmemcpy 112 9f3a6c01d2e47b58\nbad line\nfoo 8 zz\n",
        );
        assert_eq!((lib.name.as_str(), lib.arch.as_str()), ("t", "x86_64"));
        assert_eq!(
            lib.sigs,
            vec![Sig {
                name: "memcpy".into(),
                size: 112,
                hash: 0x9f3a6c01d2e47b58
            }]
        );
    }

    #[test]
    fn a_structure_file_is_read_per_build() {
        let lib = parse_types(
            "@name t\n@version 2.9\n@os linux, bsd\n@arch x86_64\n\
             struct a 16\n0 x : int\n0x8 y : struct timespec\nbad line\n\
             struct b 4\n0 z : char *\n",
        );
        assert_eq!(lib.version, "2.9");
        assert_eq!(lib.os, vec!["linux", "bsd"]);
        assert_eq!(lib.arch, "x86_64");
        assert_eq!(lib.structs.len(), 2);
        assert_eq!(lib.structs[0].size, 16);
        assert_eq!(
            lib.structs[0].fields[1],
            FieldDef {
                offset: 8,
                name: "y".into(),
                ty: "struct timespec".into()
            }
        );
        assert_eq!(lib.structs[1].fields[0].ty, "char *");
    }

    #[test]
    fn the_newest_build_that_has_the_structure_is_taken() {
        let libs = [
            parse_types("@name g\n@version 2.9\n@arch x86_64\nstruct s 8\n0 a : int\n"),
            parse_types("@name g\n@version 2.10\n@arch x86_64\nstruct s 8\n0 b : int\n"),
            parse_types("@name g\n@version 2.11\n@arch aarch64\nstruct s 8\n0 c : int\n"),
            parse_types("@name g\n@version 2.12\n@arch any\nstruct t 8\n0 d : int\n"),
        ];
        let field = |s: Option<&StructDef>| s.map(|s| s.fields[0].name.clone());
        // 2.10 sorts after 2.9, and 2.11 is for another architecture
        assert_eq!(
            field(select_struct(&libs, "g", Some("x86_64"), None, "s")).as_deref(),
            Some("b")
        );
        assert_eq!(
            field(select_struct(&libs, "g", Some("x86_64"), Some("2.9"), "s")).as_deref(),
            Some("a")
        );
        // without an architecture, builds for every architecture are considered
        assert_eq!(
            field(select_struct(&libs, "g", None, None, "s")).as_deref(),
            Some("c")
        );
        // a version that is not in the catalog is not guessed
        assert!(select_struct(&libs, "g", Some("x86_64"), Some("2.8"), "s").is_none());
        // an architecture of `any` matches every request
        assert!(select_struct(&libs, "g", Some("riscv64"), None, "t").is_some());
        assert!(select_struct(&libs, "g", None, None, "missing").is_none());
    }

    #[test]
    fn a_build_holds_from_its_since_until_the_next_one() {
        let libs = [
            parse_types("@name g\n@version 2.39\n@since 2.28\nstruct s 8\n0 old : int\n"),
            parse_types("@name g\n@version 3.1\nstruct s 8\n0 new : int\n"),
        ];
        let at = |v: &str| {
            select_struct(&libs, "g", None, Some(v), "s").map(|s| s.fields[0].name.as_str())
        };
        assert_eq!(libs[0].since, "2.28");
        // the version itself is the default
        assert_eq!(libs[1].since, "3.1");
        assert_eq!(at("2.27.9"), None);
        assert_eq!(at("2.28"), Some("old"));
        // a patch release and an older number of components compare as numbers
        assert_eq!(at("2.28.0"), Some("old"));
        assert_eq!(at("2.2.5"), None);
        assert_eq!(at("2.39.0"), Some("old"));
        assert_eq!(at("3.0"), Some("old"));
        assert_eq!(at("3.1"), Some("new"));
        assert_eq!(at("10.0"), Some("new"));
    }

    #[test]
    fn struct_stat_of_every_build_of_the_catalog() {
        // (library, arch, size, offset of st_mode, offset of st_size)
        for (library, arch, size, mode, st_size) in [
            ("darwin", "x86_64", 144, 4, 96),
            ("darwin", "arm64", 144, 4, 96),
            ("glibc", "x86_64", 144, 24, 48),
            ("musl", "x86_64", 144, 24, 48),
            ("glibc", "arm64", 128, 16, 48),
            ("musl", "arm64", 128, 16, 48),
        ] {
            let s = find_struct(library, Some(arch), None, "stat")
                .unwrap_or_else(|| panic!("{library} {arch}"));
            assert_eq!(s.size, size, "{library} {arch}");
            let at = |name: &str| s.fields.iter().find(|f| f.name == name).unwrap().offset;
            assert_eq!(at("st_mode"), mode, "{library} {arch}");
            assert_eq!(at("st_size"), st_size, "{library} {arch}");
            assert!(s.fields.windows(2).all(|w| w[0].offset < w[1].offset));
            assert!(s.fields.iter().all(|f| f.offset < s.size));
        }
        // glibc on AArch64 holds from 2.27, the oldest release it was measured on
        assert!(find_struct("glibc", Some("arm64"), Some("2.26"), "stat").is_none());
        assert!(find_struct("glibc", Some("arm64"), Some("2.27"), "stat").is_some());
    }

    #[test]
    fn struct_stat_of_glibc_on_x86_64() {
        let s = find_struct("glibc", Some("x86_64"), Some("2.39"), "stat").unwrap();
        assert_eq!(s.size, 144);
        let at = |offset| s.fields.iter().find(|f| f.offset == offset).unwrap();
        assert_eq!(at(48).name, "st_size");
        assert_eq!(at(48).ty, "int64_t");
        assert_eq!(at(72).ty, "struct timespec");
        assert!(s.fields.windows(2).all(|w| w[0].offset < w[1].offset));
        assert!(s.fields.iter().all(|f| f.offset < s.size));
        assert!(find_struct("glibc", Some("aarch64"), None, "stat").is_none());
    }

    #[test]
    fn a_declaration_is_split_into_name_result_and_parameters() {
        let d = decl("char *strchr(const char *, int)").unwrap();
        assert_eq!(d.name, "strchr");
        assert_eq!(d.ret, "char *");
        assert_eq!(d.params, vec!["const char *", "int"]);
        assert!(decl("not a declaration").is_none());
    }
}
