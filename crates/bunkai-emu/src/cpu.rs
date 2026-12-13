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
    /// a jump to an address the instruction set cannot fetch from
    Misaligned(u64),
    Fault(Fault),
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
    /// executes the instruction at the pc
    fn step(&mut self, mem: &mut Memory) -> Result<(), Trap>;
    /// Serves the system call that [`Trap::Syscall`] reported. `out` collects what the
    /// program prints. `Some(code)` is the program exiting.
    fn syscall(&mut self, mem: &mut Memory, out: &mut Vec<u8>) -> Result<Option<i64>, Fault>;
}

/// A processor for an architecture name (the lower-case names of `bunkai-core`'s `Arch`).
pub fn create(arch: &str) -> Option<Box<dyn Cpu>> {
    match arch {
        "riscv32" => Some(Box::new(crate::riscv::Rv32::default())),
        _ => None,
    }
}

/// The names [`create`] accepts.
pub const ARCHS: &[&str] = &["riscv32"];
