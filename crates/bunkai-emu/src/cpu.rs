//! What an instruction set has to provide to be emulated.

use crate::memory::{Fault, Memory};

/// Why an instruction did not complete normally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    /// `ecall` / `svc` / `syscall`: the machine serves it (see [`Cpu::syscall`])
    Syscall,
    /// a breakpoint instruction; the pc is already past it
    Break,
    /// the bytes at the pc are not an instruction this emulator knows
    Illegal(u32),
    /// a misaligned instruction or atomic access
    Misaligned(u64),
    Fault(Fault),
    /// Division by zero or quotient overflow.
    Divide,
}

impl From<Fault> for Trap {
    fn from(f: Fault) -> Self {
        Trap::Fault(f)
    }
}

/// What the instruction at the pc does to the call stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Other,
    /// a jump that saves a return address
    Call,
    /// a jump through the return address
    Return,
}

/// A processor: its registers and how one instruction changes them and the memory.
pub trait Cpu {
    /// width of a register in bits
    fn bits(&self) -> u32;
    /// register names, in the order of [`Cpu::reg`] (the pc is not one of them)
    fn reg_names(&self) -> &'static [&'static str];
    fn reg(&self, index: usize) -> u64;
    fn set_reg(&mut self, index: usize, value: u64);
    /// The registers in the order of [`Cpu::reg`], as many as fit in `out`; returns how
    /// many. One call instead of a call per register, for what runs on every instruction.
    fn regs(&self, out: &mut [u64]) -> usize {
        let n = self.reg_names().len().min(out.len());
        for (i, o) in out.iter_mut().enumerate().take(n) {
            *o = self.reg(i);
        }
        n
    }
    fn pc(&self) -> u64;
    fn set_pc(&mut self, pc: u64);
    /// zero the registers, then start at `pc` with the stack pointer at `sp`
    fn reset(&mut self, pc: u64, sp: u64);
    /// what the instruction at the pc is, for stepping over calls (does not execute it)
    fn flow(&self, mem: &Memory) -> Flow;
    /// whether the instruction at the pc jumps or calls to an address it computes
    /// (returns do not count)
    fn indirect(&self, mem: &Memory) -> bool;
    /// executes the instruction at the pc
    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap>;
    /// Serves the system call that [`Trap::Syscall`] reported. `out` collects what the
    /// program prints. `Some(code)` is the program exiting.
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault>;
}

/// A processor for an architecture name (the lower-case names of `bunkai-core`'s `Arch`).
pub fn create(arch: &str) -> Option<Box<dyn Cpu>> {
    match arch {
        "x86_64" => Some(Box::new(crate::x64::X64::default())),
        "arm64" => Some(Box::new(crate::arm64::Arm64::default())),
        "riscv64" => Some(Box::new(crate::riscv::rv64::Rv64::default())),
        "riscv32" => Some(Box::new(crate::riscv::Rv32::default())),
        _ => None,
    }
}

/// The names [`create`] accepts.
pub const ARCHS: &[&str] = &["riscv32", "riscv64", "arm64", "x86_64"];

// Linux generic syscall numbers. No host I/O.
pub(crate) fn linux(
    n: u64,
    [fd, addr, len]: [u64; 3],
    mem: &mut Memory,
    out: &mut Vec<u8>,
) -> Result<(u64, Option<i64>), Fault> {
    let result = match n {
        93 | 94 => return Ok((fd, Some(fd as i32 as i64))),
        64 if matches!(fd, 1 | 2) => {
            let mut buf = vec![0; len.min(65536) as usize];
            mem.read(addr, &mut buf)?;
            out.extend_from_slice(&buf[..buf.len().min((1usize << 20).saturating_sub(out.len()))]);
            buf.len() as u64
        }
        63 => 0,
        _ => -38i64 as u64,
    };
    Ok((result, None))
}
