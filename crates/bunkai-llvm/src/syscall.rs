//! System calls: which instruction makes one, and which registers carry its number, its
//! arguments and its result, and which it changes besides.
//!
//! The kernel restores every register on a context switch; across the call itself the system's
//! convention says what changes. That convention differs between systems: Linux returns a failure
//! as a negative error number in the result, the BSDs and Darwin return the error number itself
//! and say that it is one in the carry flag (FreeBSD on RISC-V: in t0), with a second result in
//! another register. On a system whose convention is not known here a system call stays an
//! instruction the lifter does not lift, which may change anything.
//!
//! The lifter makes every convention one call, `__bunkai_syscall(number, ...)`, which returns what
//! Linux does (`-errno` on failure); the registers of a BSD are made from that result.

use bunkai_core::disasm::Insn;
use bunkai_core::{Arch, Format, Program};

/// How a system call says that it failed.
pub(crate) enum Failure {
    /// the result is the negative error number (Linux)
    Negative,
    /// the result is the error number, and the carry flag is set (the BSDs, Darwin)
    Carry,
    /// the result is the error number, and this register is 1 (FreeBSD on RISC-V)
    Register(&'static str),
}

/// How a system call passes its values, by register name.
pub(crate) struct Convention {
    /// the register that holds the number of the call
    pub number: &'static str,
    /// the registers of its arguments, in order
    pub args: [&'static str; 6],
    /// the register the result comes back in
    pub result: &'static str,
    /// the register a second result comes back in (`pipe`, `fork`)
    pub second: Option<&'static str>,
    /// the other registers it changes
    pub clobbered: &'static [&'static str],
    /// the numbers of the calls that never return (`exit`, `exit_group`)
    pub exits: &'static [u64],
    /// how it says that it failed
    pub failure: Failure,
}

impl Convention {
    /// The registers the call writes.
    pub fn writes(&self) -> impl Iterator<Item = &'static str> + '_ {
        let error = match self.failure {
            Failure::Register(r) => Some(r),
            _ => None,
        };
        std::iter::once(self.result)
            .chain(self.second)
            .chain(error)
            .chain(self.clobbered.iter().copied())
    }
}

/// `syscall`: the instruction keeps the return address in rcx and the flags in r11.
const LINUX_X86_64: Convention = Convention {
    number: "rax",
    args: ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    result: "rax",
    second: None,
    clobbered: &["rcx", "r11"],
    exits: &[60, 231],
    failure: Failure::Negative,
};

/// `svc #0`
const LINUX_ARM64: Convention = Convention {
    number: "x8",
    args: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    second: None,
    clobbered: &[],
    exits: &[93, 94],
    failure: Failure::Negative,
};

/// `ecall`
const LINUX_RISCV: Convention = Convention {
    number: "a7",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    second: None,
    clobbered: &[],
    exits: &[93, 94],
    failure: Failure::Negative,
};

/// `syscall` on FreeBSD, NetBSD and OpenBSD. Besides rcx and r11 of the instruction, FreeBSD
/// does not restore all of r8 to r10 on its fast way back, so they are taken as changed.
const BSD_X86_64: Convention = Convention {
    number: "rax",
    args: ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    result: "rax",
    second: Some("rdx"),
    clobbered: &["rcx", "r11", "r8", "r9", "r10"],
    exits: &[1],
    failure: Failure::Carry,
};

/// `svc #0` on FreeBSD
const FREEBSD_ARM64: Convention = Convention {
    number: "x8",
    args: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    second: Some("x1"),
    clobbered: &[],
    exits: &[1],
    failure: Failure::Carry,
};

/// `ecall` on FreeBSD: the number is in t0, and t0 says whether it failed
const FREEBSD_RISCV: Convention = Convention {
    number: "t0",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    second: Some("a1"),
    clobbered: &[],
    exits: &[1],
    failure: Failure::Register("t0"),
};

/// `syscall` on Darwin: the number carries its class in bits 24 and up (2 for the BSD calls, 1 for
/// the Mach traps)
const DARWIN_X86_64: Convention = Convention {
    number: "rax",
    args: ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
    result: "rax",
    second: Some("rdx"),
    clobbered: &["rcx", "r11"],
    exits: &[0x200_0001],
    failure: Failure::Carry,
};

/// `svc #0x80` on Darwin: the number is in x16 (negative for the Mach traps)
const DARWIN_ARM64: Convention = Convention {
    number: "x16",
    args: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    second: Some("x1"),
    clobbered: &[],
    exits: &[1],
    failure: Failure::Carry,
};

/// The systems whose conventions are known.
#[derive(Clone, Copy, PartialEq, Eq)]
enum System {
    Linux,
    FreeBsd,
    /// NetBSD and OpenBSD: their convention on x86-64 is FreeBSD's
    OtherBsd,
    Darwin,
}

fn system(prog: &Program) -> Option<System> {
    match prog.bin.info.format {
        Format::MachO => Some(System::Darwin),
        Format::Elf if prog.bin.toolchain.is_linux_elf() => Some(System::Linux),
        Format::Elf => match prog.bin.toolchain.os_abi? {
            9 => Some(System::FreeBsd),
            2 | 12 => Some(System::OtherBsd),
            _ => None,
        },
        _ => None,
    }
}

/// The convention of the system call `i` makes, when it makes one on a system whose convention is
/// known.
pub(crate) fn convention(prog: &Program, i: &Insn) -> Option<&'static Convention> {
    use System::*;
    let svc = |imm: &[&str]| imm.contains(&i.op_str.trim());
    let system = system(prog)?;
    match (prog.bin.info.arch, i.mnemonic.as_str()) {
        (Arch::X86_64, "syscall") => Some(match system {
            Linux => &LINUX_X86_64,
            FreeBsd | OtherBsd => &BSD_X86_64,
            Darwin => &DARWIN_X86_64,
        }),
        (Arch::Arm64, "svc") => match system {
            Linux if svc(&["#0", "#0x0"]) => Some(&LINUX_ARM64),
            FreeBsd if svc(&["#0", "#0x0"]) => Some(&FREEBSD_ARM64),
            Darwin if svc(&["#0x80", "#128"]) => Some(&DARWIN_ARM64),
            _ => None,
        },
        (Arch::RiscV32 | Arch::RiscV64, "ecall") => match system {
            Linux => Some(&LINUX_RISCV),
            FreeBsd => Some(&FREEBSD_RISCV),
            _ => None,
        },
        _ => None,
    }
}
