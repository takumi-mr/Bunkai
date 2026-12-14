//! Capstone-backed decoding shared by the built-in architecture plugins.
//!
//! Capstone only gives us mnemonics, operand text and instruction groups; the
//! meaning of an instruction (call? return? data reference?) is supplied per
//! architecture through [`Semantics`].

use crate::disasm::{Flow, Insn, JumpTable, last_operand_value};
use crate::loader::{Arch, Binary, Endian};
use crate::plugin::CodeDecoder;
use capstone::{Capstone, InsnGroupType};
use std::collections::BTreeMap;

/// Per-architecture interpretation of Capstone output.
pub trait Semantics: Send + Sync + 'static {
    fn is_call(&self, _m: &str, _op: &str) -> bool {
        false
    }
    fn is_ret(&self, _m: &str, _op: &str) -> bool {
        false
    }
    fn is_jump(&self, _m: &str, _op: &str) -> bool {
        false
    }
    fn is_unconditional(&self, _m: &str, _op: &str) -> bool {
        true
    }
    fn is_halt(&self, _m: &str) -> bool {
        false
    }
    /// Absolute data address referenced by this single instruction.
    /// `mode` is the instruction set the instruction was decoded with.
    fn mem_ref(&self, _mode: Arch, _i: &Insn) -> Option<u64> {
        None
    }
    /// Trust Capstone's instruction groups (call / ret / jump) in addition to mnemonics.
    fn use_groups(&self) -> bool {
        true
    }
    /// Branch operands are printed as PC-relative offsets instead of absolute addresses.
    fn relative_targets(&self) -> bool {
        false
    }
    /// Branch through a register: the last operand is not a target address.
    fn register_branch(&self, _m: &str) -> bool {
        false
    }
    /// Where the indirect jump `jump` can go when it is a jump table, found from the
    /// instructions decoded before it (see [`CodeDecoder::jump_table`]).
    fn jump_table(
        &self,
        _mode: Arch,
        _bin: &Binary,
        _before: &BTreeMap<u64, Insn>,
        _jump: &Insn,
    ) -> Option<JumpTable> {
        None
    }
}

/// Build a Capstone handle with detail mode for `arch`.
pub fn capstone_for(arch: Arch, endian: Endian) -> Result<Capstone, String> {
    use capstone::{Endian as CE, arch::*};
    let e = match endian {
        Endian::Little => CE::Little,
        Endian::Big => CE::Big,
    };
    let r = match arch {
        Arch::X86 => Capstone::new().x86().mode(x86::ArchMode::Mode32).build(),
        Arch::X86_64 => Capstone::new().x86().mode(x86::ArchMode::Mode64).build(),
        Arch::Arm => Capstone::new()
            .arm()
            .mode(arm::ArchMode::Arm)
            .endian(e)
            .build(),
        Arch::Thumb => Capstone::new()
            .arm()
            .mode(arm::ArchMode::Thumb)
            .endian(e)
            .build(),
        Arch::Arm64 => Capstone::new().arm64().mode(arm64::ArchMode::Arm).build(),
        Arch::Mips => Capstone::new()
            .mips()
            .mode(mips::ArchMode::Mips32)
            .endian(e)
            .build(),
        Arch::Mips64 => Capstone::new()
            .mips()
            .mode(mips::ArchMode::Mips64)
            .endian(e)
            .build(),
        Arch::Ppc => Capstone::new()
            .ppc()
            .mode(ppc::ArchMode::Mode32)
            .endian(CE::Big)
            .build(),
        Arch::Ppc64 => Capstone::new()
            .ppc()
            .mode(ppc::ArchMode::Mode64)
            .endian(e)
            .build(),
        Arch::RiscV32 => Capstone::new()
            .riscv()
            .mode(riscv::ArchMode::RiscV32)
            .extra_mode([riscv::ArchExtraMode::RiscVC].into_iter())
            .build(),
        Arch::RiscV64 => Capstone::new()
            .riscv()
            .mode(riscv::ArchMode::RiscV64)
            .extra_mode([riscv::ArchExtraMode::RiscVC].into_iter())
            .build(),
        Arch::Jvm | Arch::Dalvik | Arch::Wasm | Arch::Unknown | Arch::External(_) => {
            return Err("unknown architecture".into());
        }
    };
    let mut cs = r.map_err(|e| e.to_string())?;
    cs.set_detail(true).map_err(|e| e.to_string())?;
    Ok(cs)
}

/// Minimum instruction alignment for an instruction set.
pub fn align_of(arch: Arch) -> u64 {
    match arch {
        Arch::X86 | Arch::X86_64 => 1,
        Arch::Thumb | Arch::RiscV32 | Arch::RiscV64 => 2,
        _ => 4,
    }
}

/// One Capstone handle bound to an instruction set and its semantics.
pub struct CsEngine<S: Semantics> {
    cs: Capstone,
    mode: Arch,
    sem: S,
}

impl<S: Semantics> CsEngine<S> {
    pub fn new(mode: Arch, endian: Endian, sem: S) -> Result<Self, String> {
        Ok(CsEngine {
            cs: capstone_for(mode, endian)?,
            mode,
            sem,
        })
    }

    pub fn mode(&self) -> Arch {
        self.mode
    }

    pub fn decode(&self, code: &[u8], addr: u64) -> Option<Insn> {
        let insns = self.cs.disasm_count(code, addr, 1).ok()?;
        let i = insns.iter().next()?;
        let groups: Vec<u32> = self
            .cs
            .insn_detail(i)
            .map(|d| d.groups().iter().map(|g| g.0 as u32).collect())
            .unwrap_or_default();
        let mut insn = Insn {
            addr: i.address(),
            size: i.len() as u32,
            bytes: i.bytes().to_vec(),
            mnemonic: i.mnemonic().unwrap_or("").to_string(),
            op_str: i.op_str().unwrap_or("").to_string(),
            flow: Flow::Seq,
            target: None,
            mem_ref: None,
            targets: vec![],
        };
        self.classify(&mut insn, &groups);
        Some(insn)
    }

    fn classify(&self, i: &mut Insn, groups: &[u32]) {
        let has = |g: InsnGroupType::Type| groups.contains(&{ g });
        let sem = &self.sem;
        let m = i.mnemonic.as_str();
        let op = i.op_str.as_str();
        let (is_call, is_ret, is_jump) = if sem.use_groups() {
            (
                has(InsnGroupType::CS_GRP_CALL) || sem.is_call(m, op),
                has(InsnGroupType::CS_GRP_RET)
                    || has(InsnGroupType::CS_GRP_IRET)
                    || sem.is_ret(m, op),
                has(InsnGroupType::CS_GRP_JUMP)
                    || has(InsnGroupType::CS_GRP_BRANCH_RELATIVE)
                    || sem.is_jump(m, op),
            )
        } else {
            // decide purely from mnemonics, in priority order
            let ret = sem.is_ret(m, op);
            let call = !ret && sem.is_call(m, op);
            let jump = !ret && !call && sem.is_jump(m, op);
            (call, ret, jump)
        };

        let target = if (is_call || is_jump) && !sem.register_branch(m) {
            last_operand_value(op).map(|v| {
                if sem.relative_targets() {
                    (i.addr as i128 + v) as u64
                } else {
                    v as u64
                }
            })
        } else {
            None
        };

        i.flow = if is_ret {
            Flow::Ret
        } else if is_call {
            if target.is_some() {
                Flow::Call
            } else {
                Flow::IndirectCall
            }
        } else if is_jump {
            let unconditional = sem.is_unconditional(m, op);
            match (target.is_some(), unconditional) {
                (true, true) => Flow::Jump,
                (true, false) => Flow::CondJump,
                (false, true) => Flow::IndirectJump,
                (false, false) => Flow::CondJump,
            }
        } else if sem.is_halt(m) {
            Flow::Halt
        } else {
            Flow::Seq
        };
        i.target = target;
        if matches!(i.flow, Flow::Seq | Flow::IndirectCall | Flow::IndirectJump) {
            i.mem_ref = sem.mem_ref(self.mode, i);
        }
    }
}

/// Decoder for single-mode instruction sets.
pub struct CsDecoder<S: Semantics>(pub CsEngine<S>);

impl<S: Semantics> CodeDecoder for CsDecoder<S> {
    fn decode(&self, _bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        self.0.decode(code, addr)
    }
    fn align(&self, _bin: &Binary, _addr: u64) -> u64 {
        align_of(self.0.mode)
    }
    fn jump_table(
        &self,
        bin: &Binary,
        before: &BTreeMap<u64, Insn>,
        jump: &Insn,
    ) -> Option<JumpTable> {
        self.0.sem.jump_table(self.0.mode, bin, before, jump)
    }
}

/// `last_operand_value` as an address when it looks like one (>= 0x1000).
pub fn abs_imm_ref(op: &str) -> Option<u64> {
    let v = last_operand_value(op)?;
    if v >= 0x1000 { Some(v as u64) } else { None }
}
