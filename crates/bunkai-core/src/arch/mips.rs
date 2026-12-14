//! MIPS (32/64, branch delay slots).

use super::capstone::{CsDecoder, CsEngine, Semantics};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};

pub struct MipsPlugin;

struct Mips;

impl Semantics for Mips {
    fn is_call(&self, m: &str, _op: &str) -> bool {
        matches!(m, "jal" | "jalr" | "bal" | "jalx")
    }
    fn is_ret(&self, m: &str, op: &str) -> bool {
        m == "jr" && op == "$ra"
    }
    fn is_unconditional(&self, m: &str, _op: &str) -> bool {
        matches!(m, "j" | "jr" | "b")
    }
}

struct MipsDecoder(CsDecoder<Mips>);

impl CodeDecoder for MipsDecoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<crate::Insn> {
        self.0.decode(bin, code, addr)
    }
    fn jump_table(
        &self,
        bin: &Binary,
        before: &std::collections::BTreeMap<u64, crate::Insn>,
        jump: &crate::Insn,
    ) -> Option<crate::JumpTable> {
        super::mips_switch::resolve(bin, before, jump)
    }
    fn align(&self, bin: &Binary, addr: u64) -> u64 {
        self.0.align(bin, addr)
    }
    fn has_delay_slot(&self) -> bool {
        true
    }
}

impl ArchPlugin for MipsPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "mips", "MIPS32 / MIPS64")
    }
    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::Mips | Arch::Mips64)
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(MipsDecoder(CsDecoder(CsEngine::new(
            bin.info.arch,
            bin.info.endian,
            Mips,
        )?))))
    }
}
