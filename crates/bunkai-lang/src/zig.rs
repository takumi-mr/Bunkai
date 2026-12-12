use crate::{Evidence, Lang};
use bunkai_core::Program;
use bunkai_llvm::Abi;

pub struct Zig;

impl Lang for Zig {
    fn id(&self) -> &'static str {
        "zig"
    }

    fn name(&self) -> &'static str {
        "Zig"
    }

    fn detect(&self, evidence: &Evidence) -> u8 {
        if evidence.symbols.iter().any(|symbol| {
            symbol_name(symbol) == "start.posixCallMainAndExit" || never_returns(symbol)
        }) {
            85
        } else {
            0
        }
    }

    fn abi(&self, program: &Program) -> Abi {
        Abi {
            never_returns,
            ..crate::default_abi(program)
        }
    }
}

fn symbol_name(symbol: &str) -> &str {
    // Mach-O adds a leading underscore to external symbols.
    symbol.strip_prefix('_').unwrap_or(symbol)
}

fn never_returns(symbol: &str) -> bool {
    let name = symbol_name(symbol);
    name == "debug.defaultPanic"
        || name.starts_with("debug.simple_panic.")
        || name.starts_with("debug.panicExtra__anon_")
        || name.starts_with("debug.FullPanic(") && name.contains(").")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunkai_core::{Binary, LoadOptions};

    #[test]
    fn recognizes_zig_runtime_symbols_without_matching_generic_panics() {
        for symbol in [
            "_debug.defaultPanic",
            "debug.FullPanic((function 'defaultPanic')).outOfBounds",
            "debug.panicExtra__anon_2685",
        ] {
            assert!(never_returns(symbol), "{symbol}");
        }
        for symbol in ["panic", "outOfBounds", "app.debug.simple_panic.call"] {
            assert!(!never_returns(symbol), "{symbol}");
            assert_eq!(
                Zig.detect(&Evidence {
                    symbols: vec![symbol.into()],
                    ..Evidence::default()
                }),
                0
            );
        }
    }

    #[test]
    fn detects_zig_and_lifts_its_bounds_panic() {
        let path = "zig_sample.elf";
        let bytes = include_bytes!("../../../samples/zig_sample.elf").to_vec();
        let bin = Binary::load(path, bytes, &LoadOptions::default()).unwrap();
        let program = Program::analyze(bin).unwrap();
        let (lang, _) = crate::detect(&program);
        assert_eq!(lang.id(), "zig");

        let abi = lang.abi(&program);
        assert!((abi.never_returns)("debug.simple_panic.outOfBounds"));
        let byte_at = program
            .functions
            .values()
            .find(|function| function.name == "zig_sample.byteAt")
            .unwrap();
        let lifted = bunkai_llvm::lift_abi(&program, byte_at, false, &abi).unwrap();
        let (_, after_panic) = lifted
            .ir
            .split_once("call i64 @\"debug.simple_panic.outOfBounds\"(")
            .unwrap();
        assert!(after_panic.lines().any(|line| line.trim() == "unreachable"));
    }
}
