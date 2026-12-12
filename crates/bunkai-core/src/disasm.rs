//! Architecture-independent instruction model shared by all architecture plugins.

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

/// An indirect jump that indexes a table of destinations (a `switch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    /// the instruction that reads the index register in an address: the jump itself, or the
    /// load of the table entry before it. The index is the register's value there.
    pub index_at: u64,
    /// The register that holds the index there, as (its number in the plugin's
    /// `lift_registers` names, its width in bits); `None` where the lifter finds it in the
    /// operands (x86).
    #[serde(default)]
    pub index_reg: Option<(u8, u32)>,
    /// where each index goes: entry `k` is the destination for index `k`
    pub entries: Vec<u64>,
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
    /// further places control can continue at (switch tables)
    #[serde(default)]
    pub targets: Vec<u64>,
}

impl Insn {
    pub fn end(&self) -> u64 {
        self.addr + self.size as u64
    }
}

/// Value of the last comma-separated operand if it is a plain immediate.
pub fn last_operand_value(op: &str) -> Option<i128> {
    let last = op.rsplit(',').next()?.trim();
    if last.contains('[') || last.contains('(') {
        return None;
    }
    hex_or_dec(last)
}

/// Parse `#0x10`, `$-8`, `42` style immediates.
pub fn hex_or_dec(s: &str) -> Option<i128> {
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
