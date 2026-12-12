//! x86 / x86-64.

use super::capstone::{CsDecoder, CsEngine, Semantics, abs_imm_ref};
use super::x86_switch;
use crate::disasm::{Insn, JumpTable, hex_or_dec};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::BTreeMap;

pub struct X86Plugin;

struct X86;

/// The mnemonic without the prefix Capstone folds into it (`notrack jmp`, `bnd ret`, `rep ret`).
fn core(m: &str) -> &str {
    m.rsplit(' ').next().unwrap_or(m)
}

impl Semantics for X86 {
    fn is_call(&self, m: &str, _op: &str) -> bool {
        core(m) == "call"
    }
    fn is_ret(&self, m: &str, _op: &str) -> bool {
        let m = core(m);
        m.starts_with("ret") || m == "iretq" || m == "iretd"
    }
    fn is_jump(&self, m: &str, _op: &str) -> bool {
        let m = core(m);
        m.starts_with('j') || m.starts_with("loop")
    }
    fn is_unconditional(&self, m: &str, _op: &str) -> bool {
        matches!(core(m), "jmp" | "ljmp")
    }
    fn jump_table(
        &self,
        mode: Arch,
        bin: &Binary,
        before: &BTreeMap<u64, Insn>,
        jump: &Insn,
    ) -> Option<JumpTable> {
        x86_switch::jump_table(mode, bin, before, jump)
    }
    fn is_halt(&self, m: &str) -> bool {
        matches!(m, "hlt" | "ud2" | "int3")
    }
    fn mem_ref(&self, mode: Arch, i: &Insn) -> Option<u64> {
        let op = i.op_str.as_str();
        if mode == Arch::X86_64 {
            if let Some(p) = op.find("[rip") {
                let inner = op[p + 4..op[p..].find(']').map(|e| p + e)?].trim();
                let disp = if let Some(r) = inner.strip_prefix('+') {
                    hex_or_dec(r)?
                } else if let Some(r) = inner.strip_prefix('-') {
                    -hex_or_dec(r)?
                } else {
                    0
                };
                return Some((i.end() as i128 + disp) as u64);
            }
        } else if let Some(p) = op.find('[') {
            // absolute memory operands `[0x403000]`
            let inner = &op[p + 1..op.find(']')?];
            if let Some(v) = hex_or_dec(inner) {
                return Some(v as u64);
            }
        }
        // immediates that look like addresses: `push 0x403000`, `mov eax, 0x403000`
        abs_imm_ref(op)
    }
}

impl ArchPlugin for X86Plugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "x86", "x86 and x86-64")
    }
    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::X86 | Arch::X86_64)
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(CsDecoder(CsEngine::new(
            bin.info.arch,
            bin.info.endian,
            X86,
        )?)))
    }
    fn prologues(&self, arch: Arch) -> &'static [&'static [u8]] {
        match arch {
            // endbr64 / push rbp; mov rbp, rsp
            Arch::X86_64 => &[&[0xf3, 0x0f, 0x1e, 0xfa], &[0x55, 0x48, 0x89, 0xe5]],
            // push ebp; mov ebp, esp (both encodings)
            Arch::X86 => &[&[0x55, 0x89, 0xe5], &[0x55, 0x8b, 0xec]],
            _ => &[],
        }
    }
}
