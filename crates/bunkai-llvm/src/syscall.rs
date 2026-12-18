//! System calls: which instruction makes one, and which registers carry its number, its
//! arguments and its result, and which it changes besides.
//!
//! The kernel restores every register on a context switch; across the call itself the system's
//! convention says what changes. That convention differs between systems (FreeBSD and macOS
//! return a second value in rdx and an error in the carry flag), so only Linux is known: on other
//! systems a system call stays an instruction the lifter does not lift, which may change anything.

use bunkai_core::disasm::Insn;
use bunkai_core::{Arch, Format, Program};

/// How a system call passes its values, by register name.
pub(crate) struct Convention {
    /// the register that holds the number of the call
    pub number: &'static str,
    /// the registers of its arguments, in order
    pub args: [&'static str; 6],
    /// the register the result comes back in
    pub result: &'static str,
    /// the other registers it changes
    pub clobbered: &'static [&'static str],
}

/// `syscall`: the instruction keeps the return address in rcx and the flags in r11.
const LINUX_X86_64: Convention = Convention {
    number: "rax",
    args: ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    result: "rax",
    clobbered: &["rcx", "r11"],
};

/// `svc #0`
const LINUX_ARM64: Convention = Convention {
    number: "x8",
    args: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    clobbered: &[],
};

/// `ecall`
const LINUX_RISCV: Convention = Convention {
    number: "a7",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    clobbered: &[],
};

/// The convention of the system call `i` makes, when it makes one on a system whose convention is
/// known (Linux).
pub(crate) fn convention(prog: &Program, i: &Insn) -> Option<&'static Convention> {
    if prog.bin.info.format != Format::Elf || !prog.bin.toolchain.is_linux_elf() {
        return None;
    }
    match (prog.bin.info.arch, i.mnemonic.as_str(), i.op_str.trim()) {
        (Arch::X86_64, "syscall", _) => Some(&LINUX_X86_64),
        (Arch::Arm64, "svc", "#0" | "#0x0") => Some(&LINUX_ARM64),
        (Arch::RiscV32 | Arch::RiscV64, "ecall", _) => Some(&LINUX_RISCV),
        _ => None,
    }
}
