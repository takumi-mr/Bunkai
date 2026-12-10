//! PowerPC (32/64).

use super::capstone::{CsDecoder, CsEngine, Semantics};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};

pub struct PpcPlugin;

struct Ppc;

impl Semantics for Ppc {
    fn is_call(&self, m: &str, _op: &str) -> bool {
        matches!(m, "bl" | "bctrl" | "bla")
    }
    fn is_ret(&self, m: &str, _op: &str) -> bool {
        m == "blr"
    }
    fn is_unconditional(&self, m: &str, _op: &str) -> bool {
        matches!(m, "b" | "ba" | "bctr")
    }
}

impl ArchPlugin for PpcPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "ppc", "PowerPC 32 / 64")
    }
    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::Ppc | Arch::Ppc64)
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(CsDecoder(CsEngine::new(
            bin.info.arch,
            bin.info.endian,
            Ppc,
        )?)))
    }
}
