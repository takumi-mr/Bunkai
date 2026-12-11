//! Language profiles: what is specific to the language a binary was written in.
//!
//! The decompiler core (lifter, structurer, types) knows machine code and C. A [`Lang`] adds what
//! a source language changes on top of that: the calling convention the lifter must assume, how
//! symbol names are mangled, and idioms of the language the AST can be rewritten back to.
//! The language is detected from the binary ([`detect`]) or chosen by the user ([`by_id`]).
//!
//! `c` is the default profile and changes nothing.

mod c;
mod catalog;
mod go;
pub mod rust;
mod v0;

pub use catalog::{CompilerMetadata, Version, VersionEvidence};

use bunkai_core::Program;
use bunkai_decomp::ast;
use bunkai_llvm::Abi;

/// What detection looks at (kept apart from `Program` so that it can be tested on its own).
#[derive(Debug, Default, Clone)]
pub struct Evidence {
    pub sections: Vec<String>,
    pub symbols: Vec<String>,
    /// text found in the binary (string literals)
    pub strings: Vec<String>,
}

impl Evidence {
    pub fn of(p: &Program) -> Evidence {
        Evidence {
            sections: p.bin.sections.iter().map(|s| s.name.clone()).collect(),
            symbols: p
                .bin
                .symbols
                .iter()
                .map(|s| s.name.clone())
                .chain(p.bin.imports.iter().map(|i| i.name.clone()))
                .chain(p.bin.exports.iter().map(|e| e.name.clone()))
                .collect(),
            strings: p.strings.iter().map(|s| s.value.clone()).collect(),
        }
    }
}

/// Add the symbols a language's runtime tables hold but the binary's symbol table lacks (Go keeps
/// every function name in `.gopclntab`, even when stripped). Names already in the symbol table win.
pub fn recover_symbols(bin: &mut bunkai_core::Binary) -> usize {
    let found = go::pclntab_symbols(bin);
    let known: std::collections::HashSet<u64> = bin.symbols.iter().map(|s| s.addr).collect();
    let before = bin.symbols.len();
    bin.symbols
        .extend(found.into_iter().filter(|s| !known.contains(&s.addr)));
    bin.symbols.sort_by_key(|s| s.addr);
    bin.symbols.len() - before
}

pub trait Lang: Sync {
    /// Short stable identifier (`c`, `rust`, `go`), as stored in the sidecar.
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    /// How sure the evidence makes us that the binary is of this language (0..=100).
    fn detect(&self, e: &Evidence) -> u8;
    /// Compiler information recovered from the executable.
    fn compiler_metadata(&self, _p: &Program) -> Option<CompilerMetadata> {
        None
    }
    /// The calling convention the lifter should assume.
    fn abi(&self, p: &Program) -> Abi {
        default_abi(p)
    }
    /// The readable name of a symbol (`None`: it is not mangled, or not in this language's scheme).
    fn demangle(&self, _symbol: &str) -> Option<String> {
        None
    }
    /// Keep namespace separators when printing readable symbol names.
    fn qualified_symbols(&self) -> bool {
        false
    }
    /// Arguments handed to an indirect call do not count as uses of a parameter (see
    /// `bunkai_decomp::Options::ignore_indirect_args`).
    fn ignore_indirect_args(&self) -> bool {
        false
    }
    /// Upper bound of the number of parameters of functions, by address, when the binary says
    /// (Go's runtime table records the size of every function's arguments).
    fn max_params(&self, _p: &Program) -> std::collections::HashMap<u64, usize> {
        Default::default()
    }
    /// Rewrite a decompiled function toward this language's idioms.
    fn rewrite(&self, _p: &Program, _f: &mut ast::Function) {}
    /// Whether NUL-terminated strings found in the binary are the string literals of this
    /// language (Go strings carry a length instead and are not terminated).
    fn c_strings(&self) -> bool {
        true
    }
}

/// The convention of the platform: Microsoft x64 on Windows, System V elsewhere.
pub fn default_abi(p: &Program) -> Abi {
    Abi::of(p.bin.info.format)
}

static LANGS: [&dyn Lang; 3] = [&c::C, &rust::Rust, &go::Go];

/// Every profile, `c` first.
pub fn all() -> &'static [&'static dyn Lang] {
    &LANGS
}

pub fn by_id(id: &str) -> Option<&'static dyn Lang> {
    all().iter().copied().find(|l| l.id() == id)
}

/// The most likely language of the evidence and how sure we are; `c` when nothing else reaches
/// the threshold.
pub fn detect_from(e: &Evidence) -> (&'static dyn Lang, u8) {
    let best = all()
        .iter()
        .copied()
        .map(|l| (l, l.detect(e)))
        .max_by_key(|(_, s)| *s)
        .unwrap();
    if best.1 >= 50 { best } else { (all()[0], 0) }
}

pub fn detect(p: &Program) -> (&'static dyn Lang, u8) {
    *p.artifacts
        .get_or_init_shared("lang.detected", || detect_from(&Evidence::of(p)))
}

/// Resolve a displayed symbol after the caller has tried exact names and addresses.
pub fn resolve_demangled(p: &Program, lang: &dyn Lang, name: &str) -> Result<Option<u64>, String> {
    let mut matches = p
        .labels
        .iter()
        .map(|(&addr, label)| (addr, label.as_str()))
        .chain(p.functions.values().map(|f| (f.addr, f.name.as_str())))
        .filter_map(|(addr, raw)| (lang.demangle(raw).as_deref() == Some(name)).then_some(addr));
    let Some(addr) = matches.next() else {
        return Ok(None);
    };
    if matches.any(|other| other != addr) {
        return Err(format!(
            "ambiguous demangled name '{name}'; use a mangled name or address"
        ));
    }
    Ok(Some(addr))
}

/// The profile to use: the user's `choice` (`None` or `"auto"`: detect).
pub fn select(p: &Program, choice: Option<&str>) -> Result<&'static dyn Lang, String> {
    match choice
        .map(str::trim)
        .filter(|c| !c.is_empty() && *c != "auto")
    {
        None => Ok(detect(p).0),
        Some(id) => by_id(id).ok_or_else(|| {
            let ids: Vec<&str> = all().iter().map(|l| l.id()).collect();
            format!("unknown language `{id}` (auto, {})", ids.join(", "))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(sections: &[&str], symbols: &[&str]) -> Evidence {
        Evidence {
            sections: sections.iter().map(|s| s.to_string()).collect(),
            symbols: symbols.iter().map(|s| s.to_string()).collect(),
            strings: vec![],
        }
    }

    #[test]
    fn plain_c_stays_c() {
        let (l, s) = detect_from(&ev(&[".text"], &["main", "printf"]));
        assert_eq!((l.id(), s), ("c", 0));
    }

    #[test]
    fn go_is_found_by_its_sections_and_runtime() {
        let (l, _) = detect_from(&ev(&[".text", ".gopclntab"], &[]));
        assert_eq!(l.id(), "go");
        let (l, _) = detect_from(&ev(&[".text"], &["runtime.main", "main.main"]));
        assert_eq!(l.id(), "go");
    }

    #[test]
    fn rust_is_found_by_hashed_symbols() {
        let (l, _) = detect_from(&ev(
            &[".text"],
            &["_ZN4core9panicking5panic17h0123456789abcdefE"],
        ));
        assert_eq!(l.id(), "rust");
    }

    #[test]
    fn choice_overrides_detection() {
        assert!(by_id("rust").is_some() && by_id("nope").is_none());
    }
}
