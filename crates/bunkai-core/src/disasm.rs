//! Architecture-independent disassembly layer on top of Capstone.

use crate::loader::{Arch, Endian};
use capstone::{Capstone, InsnGroupType};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flow {
    /// falls through to the next instruction
    Seq,
    Call,
    IndirectCall,
    Jump,
    CondJump,
    IndirectJump,
    Ret,
    /// stops execution (hlt, ud2, int3, brk...)
    Halt,
}

impl Flow {
    pub fn ends_block(self) -> bool {
        !matches!(self, Flow::Seq | Flow::Call | Flow::IndirectCall)
    }
    pub fn falls_through(self) -> bool {
        matches!(
            self,
            Flow::Seq | Flow::Call | Flow::IndirectCall | Flow::CondJump
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Insn {
    pub addr: u64,
    pub size: u32,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub flow: Flow,
    /// direct branch/call target
    pub target: Option<u64>,
    /// computed memory / immediate address reference (rip-relative, absolute imm...)
    pub mem_ref: Option<u64>,
}

impl Insn {
    pub fn end(&self) -> u64 {
        self.addr + self.size as u64
    }
}

pub struct Disassembler {
    cs: Capstone,
    arch: Arch,
}

fn hex_or_dec(s: &str) -> Option<i128> {
    let s = s.trim().trim_start_matches('#').trim_start_matches('$');
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x") {
        i128::from_str_radix(h, 16).ok()?
    } else {
        s.parse::<i128>().ok()?
    };
    Some(if neg { -v } else { v })
}

impl Disassembler {
    pub fn new(arch: Arch, endian: Endian) -> Result<Self, String> {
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
            Arch::Unknown => return Err("unknown architecture".into()),
        };
        let mut cs = r.map_err(|e| e.to_string())?;
        cs.set_detail(true).map_err(|e| e.to_string())?;
        Ok(Disassembler { cs, arch })
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// Minimum instruction alignment / step used to skip undecodable bytes.
    pub fn align(&self) -> u64 {
        match self.arch {
            Arch::X86 | Arch::X86_64 => 1,
            Arch::Thumb | Arch::RiscV32 | Arch::RiscV64 => 2,
            _ => 4,
        }
    }

    pub fn has_delay_slot(&self) -> bool {
        matches!(self.arch, Arch::Mips | Arch::Mips64)
    }

    pub fn decode(&self, code: &[u8], addr: u64) -> Option<Insn> {
        let insns = self.cs.disasm_count(code, addr, 1).ok()?;
        let i = insns.iter().next()?;
        let mnemonic = i.mnemonic().unwrap_or("").to_string();
        let op_str = i.op_str().unwrap_or("").to_string();
        let groups: Vec<u32> = self
            .cs
            .insn_detail(i)
            .map(|d| d.groups().iter().map(|g| g.0 as u32).collect())
            .unwrap_or_default();
        let mut insn = Insn {
            addr: i.address(),
            size: i.len() as u32,
            bytes: i.bytes().to_vec(),
            mnemonic,
            op_str,
            flow: Flow::Seq,
            target: None,
            mem_ref: None,
        };
        self.classify(&mut insn, &groups);
        Some(insn)
    }

    /// Linear sweep of up to `max` instructions.
    pub fn decode_linear(&self, code: &[u8], addr: u64, max: usize) -> Vec<Insn> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < code.len() && out.len() < max {
            match self.decode(&code[off..], addr + off as u64) {
                Some(i) => {
                    off += i.size as usize;
                    out.push(i);
                }
                None => {
                    let step = (self.align() as usize).min(code.len() - off);
                    out.push(Insn {
                        addr: addr + off as u64,
                        size: step as u32,
                        bytes: code[off..off + step].to_vec(),
                        mnemonic: ".byte".into(),
                        op_str: code[off..off + step]
                            .iter()
                            .map(|b| format!("0x{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        flow: Flow::Halt,
                        target: None,
                        mem_ref: None,
                    });
                    off += step;
                }
            }
        }
        out
    }

    fn last_operand_value(&self, op: &str) -> Option<i128> {
        let last = op.rsplit(',').next()?.trim();
        if last.contains('[') || last.contains('(') {
            return None;
        }
        hex_or_dec(last)
    }

    fn classify(&self, i: &mut Insn, groups: &[u32]) {
        let has = |g: InsnGroupType::Type| groups.contains(&{ g });
        let m = i.mnemonic.as_str();
        let op = i.op_str.as_str();
        let riscv = matches!(self.arch, Arch::RiscV32 | Arch::RiscV64);
        let (is_call, is_ret, is_jump) = if riscv {
            // RISC-V: decide purely from mnemonic + link register
            let ret = self.mnemonic_is_ret(m, op);
            let call = !ret && self.mnemonic_is_call(m, op);
            let jump = !ret && !call && self.mnemonic_is_jump(m);
            (call, ret, jump)
        } else {
            (
                has(InsnGroupType::CS_GRP_CALL) || self.mnemonic_is_call(m, op),
                has(InsnGroupType::CS_GRP_RET)
                    || has(InsnGroupType::CS_GRP_IRET)
                    || self.mnemonic_is_ret(m, op),
                has(InsnGroupType::CS_GRP_JUMP)
                    || has(InsnGroupType::CS_GRP_BRANCH_RELATIVE)
                    || self.mnemonic_is_jump(m)
                    || (matches!(self.arch, Arch::Arm | Arch::Thumb)
                        && (m.starts_with("ldr") || m == "mov")
                        && op.starts_with("pc")),
            )
        };
        let register_branch = riscv && matches!(m, "jalr" | "jr" | "c.jr" | "c.jalr");

        // direct target
        let target = if (is_call || is_jump) && !register_branch {
            self.last_operand_value(op).map(|v| {
                if self.relative_targets() {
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
            match (target.is_some(), self.is_unconditional(m, op)) {
                (true, true) => Flow::Jump,
                (true, false) => Flow::CondJump,
                (false, _) if self.is_unconditional(m, op) => Flow::IndirectJump,
                (false, _) => Flow::CondJump,
            }
        } else if self.is_halt(m) {
            Flow::Halt
        } else {
            Flow::Seq
        };
        i.target = target;
        if i.flow == Flow::Seq || matches!(i.flow, Flow::IndirectCall | Flow::IndirectJump) {
            i.mem_ref = self.memory_reference(i);
        }
    }

    fn relative_targets(&self) -> bool {
        // Capstone prints PC-relative offsets (not absolute addresses) for RISC-V
        matches!(self.arch, Arch::RiscV32 | Arch::RiscV64)
    }

    fn mnemonic_is_call(&self, m: &str, op: &str) -> bool {
        match self.arch {
            Arch::X86 | Arch::X86_64 => m == "call",
            Arch::Arm | Arch::Thumb => matches!(m, "bl" | "blx"),
            Arch::Arm64 => matches!(m, "bl" | "blr" | "blraa" | "blrab"),
            Arch::Mips | Arch::Mips64 => matches!(m, "jal" | "jalr" | "bal" | "jalx"),
            Arch::Ppc | Arch::Ppc64 => matches!(m, "bl" | "bctrl" | "bla"),
            Arch::RiscV32 | Arch::RiscV64 => {
                matches!(m, "call" | "c.jal" | "c.jalr")
                    || (matches!(m, "jal" | "jalr") && (op.starts_with("ra") || !op.contains(',')))
            }
            Arch::Unknown => false,
        }
    }

    fn mnemonic_is_ret(&self, m: &str, op: &str) -> bool {
        match self.arch {
            Arch::X86 | Arch::X86_64 => m.starts_with("ret") || m == "iretq" || m == "iretd",
            Arch::Arm | Arch::Thumb => {
                (m == "bx" && op == "lr")
                    || (m.starts_with("pop") && op.contains("pc"))
                    || (m.starts_with("ldm") && op.contains("pc"))
            }
            Arch::Arm64 => m == "ret" || m == "retaa" || m == "retab" || m == "eret",
            Arch::Mips | Arch::Mips64 => m == "jr" && op == "$ra",
            Arch::Ppc | Arch::Ppc64 => m == "blr",
            Arch::RiscV32 | Arch::RiscV64 => {
                m == "ret"
                    || (matches!(m, "c.jr" | "jr") && op == "ra")
                    || (m == "jalr" && op.starts_with("zero, ra"))
            }
            Arch::Unknown => false,
        }
    }

    fn mnemonic_is_jump(&self, m: &str) -> bool {
        match self.arch {
            Arch::X86 | Arch::X86_64 => m.starts_with('j') || m.starts_with("loop"),
            Arch::Arm | Arch::Thumb => false,
            Arch::Arm64 => {
                m == "b"
                    || m.starts_with("b.")
                    || matches!(m, "cbz" | "cbnz" | "tbz" | "tbnz" | "br")
            }
            Arch::RiscV32 | Arch::RiscV64 => {
                m.starts_with('b')
                    || matches!(
                        m,
                        "j" | "jr" | "jal" | "jalr" | "c.j" | "c.jr" | "c.beqz" | "c.bnez"
                    )
            }
            _ => false,
        }
    }

    fn is_unconditional(&self, m: &str, op: &str) -> bool {
        match self.arch {
            Arch::X86 | Arch::X86_64 => m == "jmp" || m == "ljmp",
            Arch::Arm | Arch::Thumb => {
                matches!(m, "b" | "b.w" | "bx")
                    || (m.starts_with("ldr") && op.starts_with("pc"))
                    || (m == "mov" && op.starts_with("pc"))
            }
            Arch::Arm64 => matches!(m, "b" | "br" | "braa" | "brab"),
            Arch::Mips | Arch::Mips64 => matches!(m, "j" | "jr" | "b"),
            Arch::Ppc | Arch::Ppc64 => matches!(m, "b" | "ba" | "bctr"),
            Arch::RiscV32 | Arch::RiscV64 => {
                matches!(m, "j" | "jr" | "jal" | "jalr" | "c.j" | "c.jr")
            }
            Arch::Unknown => true,
        }
    }

    fn is_halt(&self, m: &str) -> bool {
        match self.arch {
            Arch::X86 | Arch::X86_64 => matches!(m, "hlt" | "ud2" | "int3"),
            Arch::Arm64 => matches!(m, "brk" | "udf"),
            Arch::Arm | Arch::Thumb => matches!(m, "udf" | "bkpt"),
            Arch::RiscV32 | Arch::RiscV64 => {
                matches!(m, "unimp" | "c.unimp" | "ebreak" | "c.ebreak")
            }
            _ => false,
        }
    }

    /// Compute an absolute address that an instruction references as data.
    fn memory_reference(&self, i: &Insn) -> Option<u64> {
        let op = i.op_str.as_str();
        match self.arch {
            Arch::X86_64 => {
                if let Some(p) = op.find("[rip") {
                    let inner = &op[p + 4..op[p..].find(']').map(|e| p + e)?];
                    let inner = inner.trim();
                    let disp = if let Some(r) = inner.strip_prefix('+') {
                        hex_or_dec(r)?
                    } else if let Some(r) = inner.strip_prefix('-') {
                        -hex_or_dec(r)?
                    } else {
                        0
                    };
                    return Some((i.end() as i128 + disp) as u64);
                }
                self.abs_imm_ref(op)
            }
            Arch::X86 => {
                // absolute memory operands `[0x403000]` and immediates `push 0x403000`
                if let Some(p) = op.find('[') {
                    let inner = &op[p + 1..op.find(']')?];
                    if let Some(v) = hex_or_dec(inner) {
                        return Some(v as u64);
                    }
                }
                self.abs_imm_ref(op)
            }
            Arch::Arm64 => {
                if matches!(i.mnemonic.as_str(), "adr" | "adrp") {
                    return self.last_operand_value(op).map(|v| v as u64);
                }
                if i.mnemonic.starts_with("ldr") && op.contains("#0x") && !op.contains('[') {
                    return self.last_operand_value(op).map(|v| v as u64);
                }
                None
            }
            Arch::Arm | Arch::Thumb => {
                // ldr rX, [pc, #imm]  => literal pool
                if i.mnemonic.starts_with("ldr") && op.contains("[pc") {
                    let imm = op
                        .split('#')
                        .nth(1)
                        .and_then(|s| hex_or_dec(s.trim_end_matches(']')))
                        .unwrap_or(0);
                    let pc = if self.arch == Arch::Thumb {
                        (i.addr + 4) & !3
                    } else {
                        i.addr + 8
                    };
                    return Some((pc as i128 + imm) as u64);
                }
                if i.mnemonic == "adr" {
                    return self.last_operand_value(op).map(|v| v as u64);
                }
                None
            }
            _ => None,
        }
    }

    fn abs_imm_ref(&self, op: &str) -> Option<u64> {
        let v = self.last_operand_value(op)?;
        if v >= 0x1000 { Some(v as u64) } else { None }
    }
}
