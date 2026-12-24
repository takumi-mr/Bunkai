//! RISC-V (RV32/RV64 with the C extension).

use super::capstone::{CsDecoder, CsEngine, Semantics};
use super::riscv_switch;
use super::{operands, parse_imm, parse_simm};
use crate::disasm::{Flow, Insn, JumpTable};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::{BTreeMap, HashMap};

#[path = "riscv_ext.rs"]
mod ext;
#[path = "riscv_lift.rs"]
mod lift;

pub struct RiscVPlugin;

struct RiscV;

impl Semantics for RiscV {
    fn is_call(&self, m: &str, op: &str) -> bool {
        matches!(m, "call" | "c.jal" | "c.jalr")
            || (matches!(m, "jal" | "jalr")
                && (op.starts_with("ra")
                    || op.starts_with("x1,")
                    || op.starts_with("t0,")
                    || op.starts_with("x5,")
                    || !op.contains(',')))
    }
    fn is_ret(&self, m: &str, op: &str) -> bool {
        m == "ret"
            || (matches!(m, "c.jr" | "jr") && op == "ra")
            || (m == "jalr" && op.starts_with("zero, ra"))
    }
    fn is_jump(&self, m: &str, _op: &str) -> bool {
        matches!(
            m,
            "beq"
                | "bne"
                | "blt"
                | "bge"
                | "bltu"
                | "bgeu"
                | "beqz"
                | "bnez"
                | "blez"
                | "bgez"
                | "bltz"
                | "bgtz"
                | "bgt"
                | "ble"
                | "bgtu"
                | "bleu"
        ) || matches!(
            m,
            "j" | "jr" | "jal" | "jalr" | "c.j" | "c.jr" | "c.beqz" | "c.bnez"
        )
    }
    fn is_unconditional(&self, m: &str, _op: &str) -> bool {
        matches!(m, "j" | "jr" | "jal" | "jalr" | "c.j" | "c.jr")
    }
    fn is_halt(&self, m: &str) -> bool {
        matches!(m, "unimp" | "c.unimp" | "ebreak" | "c.ebreak")
    }
    // Capstone's RISC-V groups are unreliable (e.g. `jal` with a link register)
    fn use_groups(&self) -> bool {
        false
    }
    fn relative_targets(&self) -> bool {
        true
    }
    fn register_branch(&self, m: &str) -> bool {
        matches!(m, "jalr" | "jr" | "c.jr" | "c.jalr")
    }
    fn jump_table(
        &self,
        mode: Arch,
        bin: &Binary,
        before: &BTreeMap<u64, Insn>,
        jump: &Insn,
    ) -> Option<JumpTable> {
        riscv_switch::jump_table(mode, lift::registers(mode).names, bin, before, jump)
    }
}

/// Capstone, and the extensions it does not know.
struct Decoder(CsDecoder<RiscV>);

impl CodeDecoder for Decoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        let rv64 = bin.info.arch == Arch::RiscV64;
        let Some((size, mnemonic, op_str)) = ext::decode(code, rv64) else {
            return self.0.decode(bin, code, addr);
        };
        Some(Insn {
            addr,
            size: size as u32,
            bytes: code[..size].to_vec(),
            mnemonic: mnemonic.into(),
            op_str,
            flow: Flow::Seq,
            target: None,
            mem_ref: None,
            targets: vec![],
        })
    }
    fn align(&self, bin: &Binary, addr: u64) -> u64 {
        self.0.align(bin, addr)
    }
    fn jump_table(
        &self,
        bin: &Binary,
        before: &BTreeMap<u64, Insn>,
        jump: &Insn,
    ) -> Option<JumpTable> {
        self.0.jump_table(bin, before, jump)
    }
}

impl ArchPlugin for RiscVPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "riscv", "RISC-V RV32 / RV64 (+C)")
    }
    fn supports(&self, arch: Arch) -> bool {
        matches!(arch, Arch::RiscV32 | Arch::RiscV64)
    }
    fn lift_registers(&self, arch: Arch) -> Option<crate::lift::Registers> {
        Some(lift::registers(arch))
    }
    fn lift_block(&self, arch: Arch, insns: &[Insn]) -> Vec<Option<crate::lift::Semantics>> {
        let regs = lift::registers(arch);
        insns.iter().map(|i| lift::lower(i, regs)).collect()
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        Ok(Box::new(Decoder(CsDecoder(CsEngine::new(
            bin.info.arch,
            bin.info.endian,
            RiscV,
        )?))))
    }
    /// Tracks `auipc` results per register and resolves `addi` / loads / stores off them.
    fn block_refs(&self, _bin: &Binary, insns: &[Insn]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut pages: HashMap<String, u64> = HashMap::new();
        for i in insns {
            if let Some(r) = i.mem_ref {
                out.push((i.addr, r));
            }
            let ops = operands(&i.op_str);
            match i.mnemonic.as_str() {
                "auipc" if ops.len() == 2 => {
                    if let Some(imm) = parse_imm(ops[1]) {
                        let imm = ((imm as i64) << 44 >> 44) << 12; // sign-extend 20 bits
                        pages.insert(ops[0].to_string(), (i.addr as i64 + imm) as u64);
                    }
                }
                "addi" | "c.addi" if ops.len() == 3 => {
                    if let (Some(page), Some(off)) =
                        (pages.get(ops[1]).copied(), parse_simm(ops[2]))
                    {
                        out.push((i.addr, (page as i64 + off) as u64));
                    }
                }
                m if (m.starts_with('l')
                    || m.starts_with('s')
                    || m.starts_with("c.l")
                    || m.starts_with("c.s")
                    || m.starts_with("fl")
                    || m.starts_with("fs"))
                    && ops.len() == 2 =>
                {
                    // ld rd, off(base)
                    if let Some((off, base)) = ops[1].trim_end_matches(')').split_once('(')
                        && let (Some(page), Some(off)) = (pages.get(base).copied(), parse_simm(off))
                    {
                        out.push((i.addr, (page as i64 + off) as u64));
                    }
                }
                _ => {}
            }
        }
        out
    }
}
