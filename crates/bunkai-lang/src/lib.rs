//! Language profiles: what is specific to the language a binary was written in.
//!
//! The decompiler core (lifter, structurer, types) knows machine code and C. A [`Lang`] adds what
//! a source language changes on top of that: the calling convention the lifter must assume, how
//! symbol names are mangled, and idioms of the language the AST can be rewritten back to.
//! The language is detected from the binary ([`detect`]) or chosen by the user ([`by_id`]).
//!
//! `c` is the default profile and changes nothing.

mod arc;
mod c;
mod catalog;
mod cpp;
mod go;
mod objc;
pub mod rust;
mod swift;
mod v0;
mod zig;

pub use catalog::{CompilerMetadata, Version, VersionEvidence};
pub use cpp::readable_path;

use bunkai_core::Program;
use bunkai_decomp::ast;
use bunkai_decomp::sret::Aggregate;
use bunkai_llvm::Abi;

/// What detection looks at (kept apart from `Program` so that it can be tested on its own).
#[derive(Debug, Default, Clone)]
pub struct Evidence {
    pub sections: Vec<String>,
    pub symbols: Vec<String>,
    /// text found in the binary (string literals)
    pub strings: Vec<String>,
    /// a WebAssembly module
    pub wasm: bool,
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
            wasm: p.bin.wasm.is_some(),
        }
    }
}

/// Add names retained in runtime metadata after stripping. Names already in the symbol
/// table win.
pub fn recover_symbols(bin: &mut bunkai_core::Binary) -> usize {
    let found = go::pclntab_symbols(bin)
        .into_iter()
        .chain(objc::method_symbols(bin))
        .chain(objc::selector_stubs(bin))
        .chain(swift::metadata_symbols(bin));
    let known: std::collections::HashSet<u64> = bin.symbols.iter().map(|s| s.addr).collect();
    let before = bin.symbols.len();
    bin.symbols
        .extend(found.filter(|s| !known.contains(&s.addr)));
    bin.symbols.sort_by_key(|s| s.addr);
    bin.symbols.len() - before
}

pub trait Lang: Sync {
    /// Short stable identifier, as stored in the sidecar.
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
    /// The name of a symbol in decompiled code, when it is shorter than [`Lang::demangle`].
    fn code_name(&self, symbol: &str) -> Option<String> {
        self.demangle(symbol)
    }
    /// Several functions can have the same [`Lang::code_name`]; the output adds their addresses.
    fn overloaded_names(&self) -> bool {
        false
    }
    /// Keep namespace separators when printing readable symbol names.
    fn qualified_symbols(&self) -> bool {
        false
    }
    /// Arguments handed to an indirect call do not count as uses of a parameter (see
    /// `bunkai_decomp::Options::passed_along`).
    fn ignore_indirect_args(&self) -> bool {
        false
    }
    /// How many parameters a function of the language's runtime takes, when its body does not
    /// show it (a function that only panics never reads its arguments back).
    fn known_arity(&self, _name: &str) -> Option<usize> {
        None
    }
    /// Upper bound of the number of parameters of functions, by address, when the binary says
    /// (Go's runtime table records the size of every function's arguments).
    fn max_params(&self, _p: &Program) -> std::collections::HashMap<u64, usize> {
        Default::default()
    }
    /// The aggregate that the function at `addr` returns through a hidden first argument,
    /// when the debug information says so (see [`bunkai_decomp::sret`]).
    fn aggregate_result(&self, _p: &Program, _addr: u64) -> Option<Aggregate> {
        None
    }
    /// Rewrite a decompiled function toward this language's idioms.
    fn rewrite(&self, _p: &Program, _f: &mut ast::Function) {}
    /// Whether NUL-terminated strings found in the binary are the string literals of this
    /// language (Go strings carry a length instead and are not terminated).
    fn c_strings(&self) -> bool {
        true
    }
    /// Whether a global variable of known width is shown as a variable (`g`) rather than as a
    /// cast pointer (`*(int *)&g`). The language's own rewriting may look for the latter.
    fn typed_globals(&self) -> bool {
        true
    }
}

/// The convention of the platform: Microsoft x64 on Windows, System V elsewhere.
pub fn default_abi(p: &Program) -> Abi {
    Abi {
        import_floats,
        import_longs,
        ..Abi::of(p.bin.info.format)
    }
}

/// The floating-point parameters and result of a library function, from the decompiler's catalog
/// of prototypes, by the position of the argument (see [`Abi::import_floats`]).
pub fn import_floats(name: &str) -> Option<bunkai_llvm::FloatSig> {
    let t = bunkai_decomp::proto::float_types(name)?;
    Some(bunkai_llvm::FloatSig {
        params: t.params,
        result: t.result,
        void: t.void,
        variadic: t.variadic,
    })
}

/// The `long double` parameters and result of a library function (see [`Abi::import_longs`]).
pub fn import_longs(name: &str) -> Option<bunkai_llvm::abi::LongSig> {
    let (params, result) = bunkai_decomp::proto::long_doubles(name)?;
    Some(bunkai_llvm::abi::LongSig { params, result })
}

static LANGS: [&dyn Lang; 7] = [
    &c::C,
    &cpp::Cpp,
    &rust::Rust,
    &go::Go,
    &zig::Zig,
    &objc::ObjC,
    &swift::Swift,
];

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
        .filter_map(|(addr, raw)| {
            (lang.demangle(raw).as_deref() == Some(name)
                || lang.code_name(raw).as_deref() == Some(name))
            .then_some(addr)
        });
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
            ..Evidence::default()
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

    #[test]
    fn recovers_stripped_objective_c_methods() {
        let data = include_bytes!("../../../samples/objc_arm64.macho").to_vec();
        let mut bin =
            bunkai_core::Binary::load("objc_arm64.macho", data, &Default::default()).unwrap();
        let names = [
            "+[BunkaiCounter counter]",
            "-[BunkaiCounter add:]",
            "-[BunkaiCounter value]",
            "-[BunkaiCounter setValue:]",
        ];
        assert!(!bin.symbols.iter().any(|s| names.contains(&s.name.as_str())));
        recover_symbols(&mut bin);
        assert_eq!(recover_symbols(&mut bin), 0);
        let program = Program::analyze(bin).unwrap();
        assert_eq!(detect(&program).0.id(), "objc");
        for name in names {
            assert!(program.functions.values().any(|f| f.name == name), "{name}");
        }
    }

    #[test]
    fn distinguishes_objective_c_selector_stubs_at_call_sites() {
        let data = include_bytes!("../../../samples/objc_arm64.macho").to_vec();
        let mut bin =
            bunkai_core::Binary::load("objc_arm64.macho", data, &Default::default()).unwrap();
        recover_symbols(&mut bin);
        let program = Program::analyze(bin).unwrap();
        let stubs: Vec<_> = program
            .functions
            .values()
            .filter(|f| f.thunk_of.as_deref() == Some("_objc_msgSend"))
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(
            stubs,
            [
                "_objc_msgSend$add:",
                "_objc_msgSend$counter",
                "_objc_msgSend$setValue:",
                "_objc_msgSend$value"
            ]
        );

        let add = program
            .functions
            .values()
            .find(|f| f.name == "-[BunkaiCounter add:]")
            .unwrap();
        let callees: Vec<_> = add
            .insns()
            .filter(|i| i.flow == bunkai_core::Flow::Call)
            .filter_map(|i| program.labels.get(&i.target?))
            .map(String::as_str)
            .collect();
        assert_eq!(callees, ["_objc_msgSend$value", "_objc_msgSend$setValue:"]);
    }

    #[test]
    fn swift_sections_take_precedence_over_objective_c_metadata() {
        let data = include_bytes!("../../../samples/swift_arm64.macho").to_vec();
        let bin =
            bunkai_core::Binary::load("swift_arm64.macho", data, &Default::default()).unwrap();
        let program = Program::analyze(bin).unwrap();
        let evidence = Evidence::of(&program);
        assert!(objc::ObjC.detect(&evidence) > 0);
        assert_eq!(detect(&program).0.id(), "swift");
    }
}
