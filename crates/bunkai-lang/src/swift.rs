use crate::{Evidence, Lang};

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
}
