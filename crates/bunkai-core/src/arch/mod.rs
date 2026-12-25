//! Built-in architecture plugins for machine code and bytecode.

pub mod arm;
pub mod arm64;
mod arm64_switch;
mod arm_switch;
mod back;
pub mod capstone;
pub mod dalvik;
pub mod jvm;
pub mod mips;
mod mips_switch;
pub mod ppc;
pub mod riscv;
mod riscv_switch;
pub mod wasm;
pub mod x86;
mod x86_switch;

use crate::plugin::PluginRegistry;

pub(crate) fn register(r: &mut PluginRegistry) {
    r.add_arch(x86::X86Plugin);
    r.add_arch(arm::ArmPlugin);
    r.add_arch(arm64::Arm64Plugin);
    r.add_arch(mips::MipsPlugin);
    r.add_arch(ppc::PpcPlugin);
    r.add_arch(riscv::RiscVPlugin);
    r.add_arch(jvm::JvmPlugin);
    r.add_arch(dalvik::DalvikPlugin);
    r.add_arch(wasm::WasmPlugin);
}

/// Parse an unsigned immediate (`#0x10`, `16`).
pub(crate) fn parse_imm(s: &str) -> Option<u64> {
    let s = s.trim().trim_start_matches('#');
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Parse a signed immediate; an empty string is 0.
pub(crate) fn parse_simm(s: &str) -> Option<i64> {
    let s = s.trim().trim_start_matches('#');
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let v = if s.is_empty() {
        0
    } else {
        parse_imm(s)? as i64
    };
    Some(if neg { -v } else { v })
}

/// Trimmed comma-separated operands.
pub(crate) fn operands(op: &str) -> Vec<&str> {
    op.split(',').map(|s| s.trim()).collect()
}
