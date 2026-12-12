//! AArch64.

use super::arm64_switch;
use super::capstone::{CsDecoder, CsEngine, Semantics};
use super::{operands, parse_imm};
use crate::disasm::{Insn, JumpTable, last_operand_value};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::{BTreeMap, HashMap};

#[path = "arm64_lift.rs"]
mod lift;

pub struct Arm64Plugin;

struct Arm64;

impl Semantics for Arm64 {
    fn is_call(&self, m: &str, _op: &str) -> bool {
        matches!(m, "bl" | "blr" | "blraa" | "blrab")
    }
    fn is_ret(&self, m: &str, _op: &str) -> bool {
        matches!(m, "ret" | "retaa" | "retab" | "eret")
    }
    fn is_jump(&self, m: &str, _op: &str) -> bool {
        m == "b" || m.starts_with("b.") || matches!(m, "cbz" | "cbnz" | "tbz" | "tbnz" | "br")
    }
    fn is_unconditional(&self, m: &str, _op: &str) -> bool {
        matches!(m, "b" | "br" | "braa" | "brab")
    }
    fn is_halt(&self, m: &str) -> bool {
        matches!(m, "brk" | "udf")
    }
    fn jump_table(
        &self,
        _mode: Arch,
        bin: &Binary,
        before: &BTreeMap<u64, Insn>,
        jump: &Insn,
    ) -> Option<JumpTable> {
        arm64_switch::jump_table(bin, before, jump)
    }
    fn mem_ref(&self, _mode: Arch, i: &Insn) -> Option<u64> {
        let op = i.op_str.as_str();
        if matches!(i.mnemonic.as_str(), "adr" | "adrp") {
            return last_operand_value(op).map(|v| v as u64);
        }
        // ldr x0, #0x1234 (literal)
        if i.mnemonic.starts_with("ldr") && op.contains("#0x") && !op.contains('[') {
            return last_operand_value(op).map(|v| v as u64);
        }
        None
    }
}

impl ArchPlugin for Arm64Plugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "arm64", "AArch64")
    }
    fn supports(&self, arch: Arch) -> bool {
        arch == Arch::Arm64
    }
    fn lift_registers(&self, _arch: Arch) -> Option<crate::lift::Registers> {
        Some(lift::REGISTERS)
    }
    fn lift_block(&self, _arch: Arch, insns: &[Insn]) -> Vec<Option<crate::lift::Semantics>> {
        insns.iter().map(lift::lower).collect()
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(CsDecoder(CsEngine::new(
            Arch::Arm64,
            bin.info.endian,
            Arm64,
        )?)))
    }
    /// Resolves `adrp` + `add` / `ldr` / `str` pairs (the `adrp` page alone is not a reference).
    fn block_refs(&self, _bin: &Binary, insns: &[Insn]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut pages: HashMap<String, u64> = HashMap::new();
        for i in insns {
            if let Some(r) = i.mem_ref
                && i.mnemonic != "adrp"
            {
                out.push((i.addr, r));
            }
            let ops = operands(&i.op_str);
            if i.mnemonic == "adrp" {
                if let (Some(reg), Some(v)) = (ops.first(), i.mem_ref) {
                    pages.insert(reg.to_string(), v);
                }
            } else if i.mnemonic == "add" && ops.len() == 3 {
                if let Some(page) = pages.get(ops[1])
                    && let Some(off) = parse_imm(ops[2])
                {
                    out.push((i.addr, page + off));
                }
            } else if (i.mnemonic.starts_with("ldr") || i.mnemonic.starts_with("str"))
                && ops.len() >= 2
            {
                let base = ops[1].trim_start_matches('[').trim_end_matches(']');
                if let Some(page) = pages.get(base) {
                    let off = ops
                        .get(2)
                        .and_then(|o| parse_imm(o.trim_end_matches(']').trim_end_matches('!')))
                        .unwrap_or(0);
                    out.push((i.addr, page + off));
                }
            }
        }
        out
    }
}
