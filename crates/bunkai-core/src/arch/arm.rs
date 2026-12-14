//! 32-bit ARM, with ARM/Thumb interworking.

use super::capstone::{CsEngine, Semantics, align_of};
use super::{operands, parse_imm, parse_simm};
use crate::disasm::{Insn, hex_or_dec, last_operand_value};
use crate::loader::{Arch, Binary, Endian};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::HashMap;

pub struct ArmPlugin;

#[derive(Clone, Copy)]
struct Arm;

impl Semantics for Arm {
    fn is_call(&self, m: &str, _op: &str) -> bool {
        matches!(m, "bl" | "blx")
    }
    fn is_ret(&self, m: &str, op: &str) -> bool {
        (m == "bx" && op == "lr")
            || (m.starts_with("pop") && op.contains("pc"))
            || (m.starts_with("ldm") && op.contains("pc"))
    }
    fn is_jump(&self, m: &str, op: &str) -> bool {
        // writes to pc are branches
        matches!(m, "tbb" | "tbh") || (m.starts_with("ldr") || m == "mov") && op.starts_with("pc")
    }
    fn is_unconditional(&self, m: &str, op: &str) -> bool {
        matches!(m, "b" | "b.w" | "bx" | "tbb" | "tbh")
            || (matches!(m, "ldr" | "ldr.w") && op.starts_with("pc"))
            || (m == "mov" && op.starts_with("pc"))
    }
    fn register_branch(&self, m: &str) -> bool {
        matches!(m, "tbb" | "tbh") || m.starts_with("ldr")
    }
    fn is_halt(&self, m: &str) -> bool {
        matches!(m, "udf" | "bkpt")
    }
    fn mem_ref(&self, mode: Arch, i: &Insn) -> Option<u64> {
        let op = i.op_str.as_str();
        // ldr rX, [pc, #imm]  => literal pool
        if i.mnemonic.starts_with("ldr") && op.contains("[pc") {
            if op.contains("lsl") {
                return None;
            }
            let imm = op
                .split('#')
                .nth(1)
                .and_then(|s| hex_or_dec(s.trim_end_matches(']')))
                .unwrap_or(0);
            let pc = if mode == Arch::Thumb {
                (i.addr + 4) & !3
            } else {
                i.addr + 8
            };
            return Some((pc as i128 + imm) as u64);
        }
        if i.mnemonic == "adr" {
            return last_operand_value(op).map(|v| v as u64);
        }
        None
    }
}

/// Holds an ARM and a Thumb engine and picks one per address from the
/// binary's mapping symbols (`$a` / `$t`).
struct ArmDecoder {
    arm: CsEngine<Arm>,
    thumb: CsEngine<Arm>,
}

impl ArmDecoder {
    fn at(&self, bin: &Binary, addr: u64) -> &CsEngine<Arm> {
        if bin.is_thumb_at(addr) {
            &self.thumb
        } else {
            &self.arm
        }
    }
}

impl CodeDecoder for ArmDecoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        self.at(bin, addr).decode(code, addr)
    }
    fn jump_table(
        &self,
        bin: &Binary,
        before: &std::collections::BTreeMap<u64, crate::Insn>,
        jump: &crate::Insn,
    ) -> Option<crate::JumpTable> {
        super::arm_switch::resolve(bin, before, jump)
    }
    fn align(&self, bin: &Binary, addr: u64) -> u64 {
        align_of(self.at(bin, addr).mode())
    }
}

impl ArchPlugin for ArmPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "arm", "32-bit ARM and Thumb")
    }
    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::Arm | Arch::Thumb)
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        let e = bin.info.endian;
        Ok(Box::new(ArmDecoder {
            arm: CsEngine::new(Arch::Arm, e, Arm)?,
            thumb: CsEngine::new(Arch::Thumb, e, Arm)?,
        }))
    }
    /// Literal pool constants, PIC `add rX, pc` and PLT style `add ip, pc, #imm, #rot` chains.
    fn block_refs(&self, bin: &Binary, insns: &[Insn]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut regs: HashMap<String, u64> = HashMap::new();
        for i in insns {
            if let Some(r) = i.mem_ref {
                out.push((i.addr, r));
            }
            let ops = operands(&i.op_str);
            let pc = if bin.is_thumb_at(i.addr) {
                i.addr + 4
            } else {
                i.addr + 8
            };
            let m = i.mnemonic.trim_end_matches(".w");
            if m.starts_with("ldr") && i.op_str.contains("[pc") && ops.len() >= 2 {
                // literal pool load: remember the loaded constant
                if let Some(lit) = i
                    .mem_ref
                    .and_then(|a| bin.read(a, 4))
                    .filter(|b| b.len() == 4)
                {
                    let w = [lit[0], lit[1], lit[2], lit[3]];
                    let v = if bin.info.endian == Endian::Little {
                        u32::from_le_bytes(w)
                    } else {
                        u32::from_be_bytes(w)
                    } as u64;
                    if bin.is_mapped(v) && !bin.is_exec(v) {
                        out.push((i.addr, v));
                    }
                    regs.insert(ops[0].to_string(), v);
                }
            } else if m == "add"
                && (ops.len() == 2 || ops.len() == 3)
                && ops.iter().skip(1).any(|o| *o == "pc")
                && !ops[1..].iter().any(|o| o.starts_with('#'))
            {
                // add rX, pc  (PIC: rX = literal + pc)
                if let Some(v) = regs.get(ops[0]).copied() {
                    let r = (v + pc) & 0xffff_ffff;
                    out.push((i.addr, r));
                    regs.insert(ops[0].to_string(), r);
                }
            } else if (m == "add" || m == "sub") && ops.len() >= 3 && ops[2].starts_with('#') {
                let base = if ops[1] == "pc" {
                    Some(pc)
                } else {
                    regs.get(ops[1]).copied()
                };
                let imm = parse_imm(ops[2]).unwrap_or(0) as u32;
                let rot = ops.get(3).and_then(|r| parse_imm(r)).unwrap_or(0) as u32;
                let v = imm.rotate_right(rot) as u64;
                if let Some(b) = base {
                    let r = if m == "add" {
                        b.wrapping_add(v)
                    } else {
                        b.wrapping_sub(v)
                    } & 0xffff_ffff;
                    regs.insert(ops[0].to_string(), r);
                }
            } else if m.starts_with("ldr") && ops.len() >= 2 && !i.op_str.contains("[pc") {
                let base = ops[1].trim_start_matches('[').trim_end_matches(']');
                if let Some(b) = regs.get(base).copied() {
                    let off = ops
                        .get(2)
                        .and_then(|o| parse_simm(o.trim_end_matches('!').trim_end_matches(']')))
                        .unwrap_or(0);
                    out.push((i.addr, (b as i64 + off) as u64));
                }
            }
        }
        out
    }
}

/// Single-instruction decoding loses the condition of a Thumb return in an IT
/// block. Only the final instruction of such a block can transfer control.
pub(crate) fn conditional_return(
    before: &std::collections::BTreeMap<u64, Insn>,
    jump: &Insn,
) -> bool {
    if jump.mnemonic != "bx" || jump.op_str != "lr" {
        return false;
    }
    let mut end = jump.addr;
    for (k, (_, i)) in before.range(..end).rev().take(4).enumerate() {
        if i.end() != end {
            return false;
        }
        if let Some(mask) = i.mnemonic.strip_prefix("it") {
            return mask.len() == k
                && mask.bytes().all(|c| matches!(c, b't' | b'e'))
                && i.op_str != "al";
        }
        if i.flow != crate::Flow::Seq {
            return false;
        }
        end = i.addr;
    }
    false
}
