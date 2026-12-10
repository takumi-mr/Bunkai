use crate::{Evidence, Lang};
use bunkai_core::Program;
use bunkai_llvm::Abi;

/// Go (gc toolchain): register-based calling convention since 1.17.
pub struct Go;

impl Lang for Go {
    fn id(&self) -> &'static str {
        "go"
    }
    fn name(&self) -> &'static str {
        "Go"
    }
    fn detect(&self, e: &Evidence) -> u8 {
        let has = |n: &str| e.sections.iter().any(|s| s == n);
        if has(".gopclntab") || has(".go.buildinfo") || has("__gopclntab") {
            return 95;
        }
        let rt = e
            .symbols
            .iter()
            .filter(|s| s.starts_with("runtime.") || s.starts_with("main."))
            .count();
        if e.symbols.iter().any(|s| s == "runtime.main") || rt >= 8 {
            return 90;
        }
        if e.strings.iter().any(|s| s.starts_with("Go build ID")) {
            return 80;
        }
        0
    }
    fn abi(&self, p: &Program) -> Abi {
        // the register ABI only exists on amd64
        if p.bin.info.arch == bunkai_core::Arch::X86_64 {
            Abi::go()
        } else {
            crate::default_abi(p)
        }
    }
}
