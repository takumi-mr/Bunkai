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
//! Type and structure definitions get their own directory and entry type the same way.

use std::sync::OnceLock;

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

const PROTOS: [&str; 3] = [
    include_str!("../catalog/protos/libc.txt"),
    include_str!("../catalog/protos/msvcrt.txt"),
    include_str!("../catalog/protos/win32.txt"),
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
    fn a_declaration_is_split_into_name_result_and_parameters() {
        let d = decl("char *strchr(const char *, int)").unwrap();
        assert_eq!(d.name, "strchr");
        assert_eq!(d.ret, "char *");
        assert_eq!(d.params, vec!["const char *", "int"]);
        assert!(decl("not a declaration").is_none());
    }
}
