use crate::{Evidence, Lang};
use bunkai_core::{Arch, Format, Program};
use bunkai_decomp::ast::Function;
use bunkai_llvm::{Abi, abi::SwiftCall};

mod metadata;
pub(crate) use metadata::metadata_symbols;

pub struct Swift;

impl Lang for Swift {
    fn id(&self) -> &'static str {
        "swift"
    }

    fn name(&self) -> &'static str {
        "Swift"
    }

    fn detect(&self, evidence: &Evidence) -> u8 {
        // Swift classes can also have Objective-C runtime metadata.
        if evidence.sections.iter().any(|section| {
            section.ends_with(".__swift5_types") || section.ends_with(".__swift5_typeref")
        }) {
            95
        } else {
            0
        }
    }

    fn demangle(&self, symbol: &str) -> Option<String> {
        // Preserve the label that distinguishes an import slot from the symbol it holds.
        let (prefix, symbol) = symbol
            .strip_prefix("__imp_")
            .map_or(("", symbol), |name| ("__imp_", name));
        // Legacy Swift symbols already start with an underscore before Mach-O adds its own.
        let symbol = if symbol.starts_with("__T") {
            &symbol[1..]
        } else {
            symbol
        };
        let ast = demangler::swift::parse(symbol.as_bytes(), demangler::Budget::default()).ok()?;
        Some(format!("{prefix}{ast}"))
    }

    fn known_arity(&self, name: &str) -> Option<usize> {
        match name.strip_prefix('_').unwrap_or(name) {
            "swift_retain" | "swift_release" | "swift_errorRetain" | "swift_errorRelease" => {
                Some(1)
            }
            "swift_allocError" => Some(4),
            _ => None,
        }
    }

    fn abi(&self, p: &Program) -> Abi {
        match (p.bin.info.format, p.bin.info.arch) {
            (Format::MachO, Arch::Arm64) => Abi {
                name: "swift-arm64",
                swift: Some(classify_call),
                import_floats: crate::import_floats,
                import_longs: crate::import_longs,
                ..Abi::aapcs64()
            },
            (Format::MachO, Arch::X86_64) => Abi {
                name: "swift-x86-64",
                swift: Some(classify_call),
                import_floats: crate::import_floats,
                import_longs: crate::import_longs,
                ..Abi::sysv()
            },
            _ => crate::default_abi(p),
        }
    }

    fn rewrite(&self, _p: &Program, f: &mut Function) {
        crate::arc::fold_pairs(&mut f.body, "swift_retain", "swift_release");
        crate::arc::fold_pairs(&mut f.body, "swift_errorRetain", "swift_errorRelease");
    }
}

fn classify_call(p: &Program, symbol: &str) -> SwiftCall {
    let raw = symbol.strip_prefix('_').unwrap_or(symbol);
    if !raw.starts_with("$s") || raw.ends_with("To") {
        return SwiftCall::default();
    }
    let Some(readable) = Swift.demangle(symbol) else {
        return SwiftCall::default();
    };
    let Some((signature, _)) = readable.rsplit_once(" -> ") else {
        return SwiftCall::default();
    };
    if signature.trim_end_matches(" throws").ends_with(" async") {
        return SwiftCall::default();
    }
    let context = signature
        .split(['(', '<'])
        .next()
        .filter(|name| !name.starts_with("static "))
        .and_then(|name| name.rsplit_once('.'))
        .is_some_and(|(parent, member)| {
            member != "init"
                && p.artifacts
                    .get_or_init_shared("lang.swift.classes", || metadata::class_names(&p.bin))
                    .contains(parent)
        });
    SwiftCall {
        context,
        throws: signature.ends_with(" throws"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_core::{Binary, Program};

    #[test]
    fn demangles_swift_symbol_decorations() {
        let method = "swift_arm64.BunkaiCounter.add(Swift.Int) -> Swift.Int";
        for symbol in [
            "$s11swift_arm6413BunkaiCounterC3addyS2iF",
            "_$s11swift_arm6413BunkaiCounterC3addyS2iF",
        ] {
            assert_eq!(Swift.demangle(symbol).as_deref(), Some(method));
        }
        assert_eq!(
            Swift.demangle("__TtC4Test3Foo").as_deref(),
            Some("Test.Foo")
        );
        assert_eq!(
            Swift.demangle("__imp__$sSiN").as_deref(),
            Some("__imp_type metadata for Swift.Int")
        );
    }

    #[test]
    fn leaves_other_and_malformed_names_unchanged() {
        for symbol in [
            "_main",
            "_swift_allocObject",
            "_$s",
            "$s\x01abc",
            "_ZN4Test3FooEv",
        ] {
            assert_eq!(Swift.demangle(symbol), None, "{symbol}");
        }
    }

    #[test]
    fn resolves_a_demangled_macho_function() {
        let data = include_bytes!("../../../samples/swift_arm64.macho").to_vec();
        let bin = Binary::load("swift_arm64.macho", data, &Default::default()).unwrap();
        let program = Program::analyze(bin).unwrap();
        let (lang, _) = crate::detect(&program);
        let function = program
            .functions
            .values()
            .find(|f| f.name == "_$s11swift_arm6413BunkaiCounterC3addyS2iF")
            .unwrap();
        let name = "swift_arm64.BunkaiCounter.add(Swift.Int) -> Swift.Int";
        assert_eq!(
            crate::resolve_demangled(&program, lang, name).unwrap(),
            Some(function.addr)
        );
    }

    #[test]
    fn class_methods_have_a_context_and_named_throwing_calls_have_an_error_result() {
        let data = include_bytes!("../../../samples/swift_arm64.macho").to_vec();
        let bin = Binary::load("swift_arm64.macho", data, &Default::default()).unwrap();
        let program = Program::analyze(bin).unwrap();
        let add = "_$s11swift_arm6413BunkaiCounterC3addyS2iF";
        let f = program.functions.values().find(|f| f.name == add).unwrap();
        let ir = bunkai_llvm::lift_abi(&program, f, false, &Swift.abi(&program))
            .unwrap()
            .ir;
        assert!(ir.contains("i64 %arg_x20"));
        let throwing = "_$s14BunkaiThrowing7CounterC4plusyS2iKF";
        assert!(classify_call(&program, throwing).throws);
        assert!(!classify_call(&program, "_swift_release").throws);
        assert!(!classify_call(&program, "_main").context);
    }
}
