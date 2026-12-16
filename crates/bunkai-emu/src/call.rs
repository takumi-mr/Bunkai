//! Running one function on given arguments and reporting what it did.
//!
//! [`Machine::call`] puts the arguments where the calling convention wants them,
//! makes the function return to an address that is never executed, and records the
//! instructions that ran and where the indirect jumps and calls went.

use crate::{Fault, Goal, Machine, Stop};
use std::collections::{BTreeMap, BTreeSet};

/// The return address of a called function: nothing is there.
const RETURN: u64 = 0xdead_0000;
const STACK: u64 = 0x10000;
const TLS: u64 = 0x1000;

/// What was seen while running, filled by [`Machine::run`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Trace {
    /// addresses of the instructions that ran
    pub executed: BTreeSet<u64>,
    /// where each indirect jump or call went
    pub indirect: BTreeMap<u64, BTreeSet<u64>>,
}

/// How a [`Machine::call`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// [`Stop::Reached`] when the function returned
    pub stop: Stop,
    /// the integer result register (meaningful when it returned)
    pub value: u64,
    pub trace: Trace,
}

impl Machine {
    fn set_named(&mut self, name: &str, value: u64) {
        if let Some(i) = self.cpu().reg_names().iter().position(|&n| n == name) {
            self.cpu_mut().set_reg(i, value);
        }
    }

    /// Calls the function at `entry` with integer or pointer `args` and runs up to
    /// `max` instructions. `windows` selects the Microsoft x64 convention; the other
    /// architectures have one convention. The registers are reset, the memory is kept
    /// as it is: load the image again for a run that must not see earlier writes.
    pub fn call(
        &mut self,
        entry: u64,
        args: &[u64],
        windows: bool,
        max: u64,
    ) -> Result<Call, Fault> {
        let x64 = self.arch() == "x86_64";
        let top: u64 = if self.cpu().bits() <= 32 {
            0x7ff0_0000
        } else {
            0x7fff_f000_0000
        };
        let registers: &[&str] = match self.arch() {
            "x86_64" if windows => &["rcx", "rdx", "r8", "r9"],
            "x86_64" => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "arm64" => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            _ => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        };
        let width = u64::from(self.cpu().bits() / 8);
        let stacked = args.get(registers.len()..).unwrap_or_default();
        // Microsoft x64 keeps room for the four register arguments above the return address.
        let shadow = if x64 && windows { 32 } else { 0 };
        let area = (shadow + stacked.len() as u64 * width).next_multiple_of(16);
        // Aligned to 16 bytes at the call; x86-64 then pushes the return address.
        let sp = top - area - if x64 { 8 } else { 0 };
        self.mem.map(top - STACK, STACK)?;
        self.reset(entry, sp);
        let first = sp + if x64 { 8 } else { 0 } + shadow;
        for (i, v) in stacked.iter().enumerate() {
            let at = first + i as u64 * width;
            self.mem.poke(at, &v.to_le_bytes()[..width as usize])?;
        }
        for (name, v) in registers.iter().zip(args) {
            self.set_named(name, *v);
        }
        match self.arch() {
            "x86_64" => {
                self.mem.poke(sp, &RETURN.to_le_bytes())?;
                // thread-local storage, where compilers keep the stack canary
                self.mem.map(top + TLS, TLS)?;
                self.set_named("fs_base", top + TLS);
                self.set_named("gs_base", top + TLS);
            }
            "arm64" => self.set_named("x30", RETURN),
            _ => self.set_named("ra", RETURN),
        }
        self.set_trace(true);
        self.set_goal(Goal::To(RETURN));
        let mut stop = self.run(max);
        // the last instruction allowed may be the return
        if stop == Stop::Limit && self.cpu().pc() == RETURN {
            stop = Stop::Reached;
        }
        self.set_goal(Goal::None);
        let result = if self.arch().starts_with("riscv") {
            10
        } else {
            0
        };
        Ok(Call {
            stop,
            value: self.cpu().reg(result),
            trace: self.take_trace(),
        })
    }
}
